"""WhatsApp delivery module supporting Twilio, Evolution API, and WAHA.

Kept isolated in a dedicated file so providers can be switched via
`WHATSAPP_PROVIDER` in `.env` (`twilio`, `evolution`, or `waha`) without
modifying the rest of the bot.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path

import requests
from twilio.rest import Client

from utils import RETRYABLE_STATUS_CODES, retry_call

logger = logging.getLogger(__name__)


def _ensure_whatsapp_prefix(number: str) -> str:
    """Ensure phone number uses Twilio's `whatsapp:+...` format."""
    cleaned = number.strip()
    if not cleaned:
        return ""
    if cleaned.lower().startswith("whatsapp:"):
        return "whatsapp:" + cleaned.split(":", 1)[1].strip()
    return f"whatsapp:{cleaned}"


def _extract_digits_or_jid(target: str) -> str:
    """Convert `whatsapp:+919876543210` to `919876543210`, preserving `@g.us` JIDs."""
    cleaned = target.strip()
    if cleaned.lower().startswith("whatsapp:"):
        cleaned = cleaned.split(":", 1)[1].strip()
    if "@" in cleaned:
        return cleaned
    return re.sub(r"\D", "", cleaned)


def _format_waha_chat_id(target: str) -> str:
    """Convert phone number or JID into WAHA `chatId` (`<digits>@c.us` or `@g.us`)."""
    cleaned = _extract_digits_or_jid(target)
    if not cleaned:
        return ""
    if "@" in cleaned:
        return cleaned
    return f"{cleaned}@c.us"


class WhatsAppSender(ABC):
    """Abstract interface for sending WhatsApp messages."""

    @abstractmethod
    def send(self, messages: list[str]) -> list[str]:
        """Send one or more text messages and return provider message IDs."""


class TwilioWhatsAppSender(WhatsAppSender):
    """Twilio WhatsApp API sender (works with Twilio Sandbox and production numbers)."""

    def __init__(
        self,
        *,
        account_sid: str | None = None,
        auth_token: str | None = None,
        from_number: str | None = None,
        to_number: str | None = None,
        content_sid: str | None = None,
    ) -> None:
        self.account_sid = (account_sid or os.getenv("TWILIO_ACCOUNT_SID", "")).strip()
        self.auth_token = (auth_token or os.getenv("TWILIO_AUTH_TOKEN", "")).strip()
        self.from_number = _ensure_whatsapp_prefix(
            from_number or os.getenv("TWILIO_WHATSAPP_FROM", "whatsapp:+14155238886")
        )
        self.to_number = _ensure_whatsapp_prefix(to_number or os.getenv("WHATSAPP_TO", ""))
        self.content_sid = (
            content_sid if content_sid is not None else os.getenv("TWILIO_CONTENT_SID", "")
        ).strip()

        missing = [
            name
            for name, val in (
                ("TWILIO_ACCOUNT_SID", self.account_sid),
                ("TWILIO_AUTH_TOKEN", self.auth_token),
                ("TWILIO_WHATSAPP_FROM", self.from_number),
                ("WHATSAPP_TO", self.to_number),
            )
            if not val
        ]
        if missing:
            raise RuntimeError(
                f"Missing required Twilio configuration in .env: {', '.join(missing)}"
            )

        self.client = Client(self.account_sid, self.auth_token)

    def send(self, messages: list[str]) -> list[str]:
        """Send each message chunk via Twilio WhatsApp API with retries."""
        message_ids: list[str] = []
        for idx, body in enumerate(messages, start=1):
            if not body.strip():
                continue

            def _create_message(text: str = body) -> str:
                if self.content_sid:
                    msg = self.client.messages.create(
                        from_=self.from_number,
                        to=self.to_number,
                        content_sid=self.content_sid,
                        content_variables=json.dumps({"1": text}),
                    )
                else:
                    msg = self.client.messages.create(
                        from_=self.from_number,
                        to=self.to_number,
                        body=text,
                    )
                return str(msg.sid)

            sid = retry_call(
                _create_message,
                retries=3,
                base_delay=2.0,
                logger=logger,
                operation_name=f"Twilio WhatsApp send (part {idx}/{len(messages)})",
            )
            logger.info("Sent WhatsApp message %d/%d via Twilio (SID: %s)", idx, len(messages), sid)
            message_ids.append(sid)

        return message_ids


class EvolutionWhatsAppSender(WhatsAppSender):
    """Evolution API REST sender (`/message/sendText/{instance}`)."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        instance: str | None = None,
        to_number: str | None = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("EVOLUTION_BASE_URL", "")).strip().rstrip("/")
        self.api_key = (api_key or os.getenv("EVOLUTION_API_KEY", "")).strip()
        self.instance = (instance or os.getenv("EVOLUTION_INSTANCE", "")).strip()
        raw_to = to_number or os.getenv("EVOLUTION_TO") or os.getenv("WHATSAPP_TO", "")
        self.number = _extract_digits_or_jid(raw_to)

        missing = [
            name
            for name, val in (
                ("EVOLUTION_BASE_URL", self.base_url),
                ("EVOLUTION_API_KEY", self.api_key),
                ("EVOLUTION_INSTANCE", self.instance),
                ("WHATSAPP_TO / EVOLUTION_TO", self.number),
            )
            if not val
        ]
        if missing:
            raise RuntimeError(
                f"Missing required Evolution API configuration in .env: {', '.join(missing)}"
            )

    def send(self, messages: list[str]) -> list[str]:
        """Send each message chunk via Evolution API v2 `/message/sendText/{instance}`."""
        endpoint = f"{self.base_url}/message/sendText/{self.instance}"
        headers = {
            "Content-Type": "application/json",
            "apikey": self.api_key,
        }
        message_ids: list[str] = []

        for idx, body in enumerate(messages, start=1):
            if not body.strip():
                continue

            payload = {"number": self.number, "text": body}

            def _post_message(data: dict[str, str] = payload) -> str:
                response = requests.post(endpoint, headers=headers, json=data, timeout=20)
                if response.status_code in RETRYABLE_STATUS_CODES:
                    raise requests.HTTPError(
                        f"HTTP {response.status_code} from Evolution API",
                        response=response,
                    )
                response.raise_for_status()
                resp_json = response.json() if response.content else {}
                msg_id = (
                    resp_json.get("key", {}).get("id")
                    or resp_json.get("id")
                    or f"evolution-{idx}"
                )
                return str(msg_id)

            msg_id = retry_call(
                _post_message,
                retries=3,
                base_delay=2.0,
                logger=logger,
                operation_name=f"Evolution API send (part {idx}/{len(messages)})",
            )
            logger.info("Sent WhatsApp message %d/%d via Evolution API (ID: %s)", idx, len(messages), msg_id)
            message_ids.append(msg_id)

        return message_ids


class WahaWhatsAppSender(WhatsAppSender):
    """WAHA (WhatsApp HTTP API) REST sender (`/api/sendText`)."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        session: str | None = None,
        to_number: str | None = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("WAHA_BASE_URL", "http://localhost:3000")).strip().rstrip("/")
        self.api_key = (api_key if api_key is not None else os.getenv("WAHA_API_KEY", "")).strip()
        self.session = (session or os.getenv("WAHA_SESSION", "default")).strip() or "default"
        raw_to = to_number or os.getenv("WAHA_CHAT_ID") or os.getenv("WHATSAPP_TO", "")
        self.chat_id = _format_waha_chat_id(raw_to)

        missing = [
            name
            for name, val in (
                ("WAHA_BASE_URL", self.base_url),
                ("WAHA_SESSION", self.session),
                ("WHATSAPP_TO / WAHA_CHAT_ID", self.chat_id),
            )
            if not val
        ]
        if missing:
            raise RuntimeError(
                f"Missing required WAHA configuration in .env: {', '.join(missing)}"
            )

    def send(self, messages: list[str]) -> list[str]:
        """Send each message chunk via WAHA `POST /api/sendText`."""
        endpoint = f"{self.base_url}/api/sendText"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["X-Api-Key"] = self.api_key

        message_ids: list[str] = []
        for idx, body in enumerate(messages, start=1):
            if not body.strip():
                continue

            payload = {
                "session": self.session,
                "chatId": self.chat_id,
                "text": body,
            }

            def _post_message(data: dict[str, str] = payload) -> str:
                response = requests.post(endpoint, headers=headers, json=data, timeout=20)
                if response.status_code in RETRYABLE_STATUS_CODES:
                    raise requests.HTTPError(
                        f"HTTP {response.status_code} from WAHA",
                        response=response,
                    )
                response.raise_for_status()
                resp_json = response.json() if response.content else {}
                msg_id = resp_json.get("id") or f"waha-{idx}"
                if isinstance(msg_id, dict):
                    msg_id = msg_id.get("id") or msg_id.get("_serialized") or f"waha-{idx}"
                return str(msg_id)

            msg_id = retry_call(
                _post_message,
                retries=3,
                base_delay=2.0,
                logger=logger,
                operation_name=f"WAHA send (part {idx}/{len(messages)})",
            )
            logger.info("Sent WhatsApp message %d/%d via WAHA (ID: %s)", idx, len(messages), msg_id)
            message_ids.append(msg_id)

        return message_ids


class BaileysWhatsAppSender(WhatsAppSender):
    """Local Node.js Baileys sender (free WhatsApp Web link via QR scan)."""

    def __init__(
        self,
        *,
        to_number: str | None = None,
        node_bin: str | None = None,
        script_path: str | None = None,
    ) -> None:
        raw_to = to_number or os.getenv("WHATSAPP_TO", "")
        self.target = _extract_digits_or_jid(raw_to)
        if not self.target:
            raise RuntimeError("Missing required WHATSAPP_TO in .env for Baileys sender.")

        resolved_node = (
            node_bin
            or os.getenv("NODE_BIN", "").strip()
            or shutil.which("node")
            or r"C:\Program Files\nodejs\node.exe"
        )
        if not Path(resolved_node).exists() and shutil.which(resolved_node) is None:
            raise RuntimeError(
                "Node.js executable not found. Install Node.js or set NODE_BIN in .env."
            )
        self.node_bin = resolved_node

        default_script = Path(__file__).resolve().parent / "wa_bridge" / "send.mjs"
        self.script_path = Path(script_path) if script_path else default_script
        if not self.script_path.exists():
            raise RuntimeError(f"Baileys bridge script not found: {self.script_path}")

    def send(self, messages: list[str]) -> list[str]:
        """Send messages via the local Node.js Baileys bridge."""
        non_empty = [m for m in messages if m.strip()]
        if not non_empty:
            return []

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            encoding="utf-8",
            delete=False,
        ) as tmp:
            json.dump(non_empty, tmp, ensure_ascii=False)
            tmp_path = Path(tmp.name)

        try:
            def _run_node() -> list[str]:
                proc = subprocess.run(
                    [self.node_bin, str(self.script_path), self.target, str(tmp_path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=90,
                    check=False,
                )
                if proc.returncode != 0:
                    err_text = (proc.stderr or proc.stdout).strip()
                    raise RuntimeError(f"Baileys bridge failed (exit {proc.returncode}): {err_text}")

                lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                if not lines:
                    return [f"baileys-{i}" for i in range(1, len(non_empty) + 1)]
                parsed = json.loads(lines[-1])
                return [str(x) for x in parsed.get("ids", [])]

            ids = retry_call(
                _run_node,
                retries=2,
                base_delay=2.0,
                logger=logger,
                operation_name="Baileys WhatsApp send",
            )
            logger.info("Sent %d WhatsApp message(s) via Baileys: %s", len(ids), ", ".join(ids))
            return ids
        finally:
            tmp_path.unlink(missing_ok=True)


class MetaCloudWhatsAppSender(WhatsAppSender):
    """Official Meta WhatsApp Cloud API sender (`graph.facebook.com`)."""

    def __init__(
        self,
        *,
        access_token: str | None = None,
        phone_number_id: str | None = None,
        to_number: str | None = None,
        api_version: str | None = None,
        template_name: str | None = None,
        template_lang: str | None = None,
    ) -> None:
        self.access_token = (access_token or os.getenv("META_WHATSAPP_TOKEN", "")).strip()
        self.phone_number_id = (
            phone_number_id or os.getenv("META_PHONE_NUMBER_ID", "")
        ).strip()
        raw_to = to_number or os.getenv("WHATSAPP_TO", "")
        self.to_digits = _extract_digits_or_jid(raw_to)
        self.api_version = (
            api_version or os.getenv("META_API_VERSION", "v23.0")
        ).strip() or "v23.0"
        self.template_name = (
            template_name if template_name is not None else os.getenv("META_TEMPLATE_NAME", "")
        ).strip()
        self.template_lang = (
            template_lang or os.getenv("META_TEMPLATE_LANG", "en_US")
        ).strip() or "en_US"

        missing = [
            name
            for name, val in (
                ("META_WHATSAPP_TOKEN", self.access_token),
                ("META_PHONE_NUMBER_ID", self.phone_number_id),
                ("WHATSAPP_TO", self.to_digits),
            )
            if not val
        ]
        if missing:
            raise RuntimeError(
                f"Missing required Meta Cloud API configuration in .env: {', '.join(missing)}"
            )

    def send(self, messages: list[str]) -> list[str]:
        """Send each message chunk via Meta WhatsApp Cloud API."""
        endpoint = f"https://graph.facebook.com/{self.api_version}/{self.phone_number_id}/messages"
        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Content-Type": "application/json",
        }
        message_ids: list[str] = []

        for idx, body in enumerate(messages, start=1):
            if not body.strip():
                continue

            if self.template_name:
                payload: dict[str, object] = {
                    "messaging_product": "whatsapp",
                    "recipient_type": "individual",
                    "to": self.to_digits,
                    "type": "template",
                    "template": {
                        "name": self.template_name,
                        "language": {"code": self.template_lang},
                        "components": [
                            {
                                "type": "body",
                                "parameters": [{"type": "text", "text": body}],
                            }
                        ],
                    },
                }
            else:
                payload = {
                    "messaging_product": "whatsapp",
                    "recipient_type": "individual",
                    "to": self.to_digits,
                    "type": "text",
                    "text": {"preview_url": False, "body": body},
                }

            def _post_message(data: dict[str, object] = payload) -> str:
                response = requests.post(endpoint, headers=headers, json=data, timeout=20)
                if response.status_code in RETRYABLE_STATUS_CODES:
                    raise requests.HTTPError(
                        f"HTTP {response.status_code} from Meta Cloud API",
                        response=response,
                    )
                response.raise_for_status()
                resp_json = response.json() if response.content else {}
                msgs = resp_json.get("messages") or []
                msg_id = msgs[0].get("id") if msgs else f"meta-{idx}"
                return str(msg_id)

            msg_id = retry_call(
                _post_message,
                retries=3,
                base_delay=2.0,
                logger=logger,
                operation_name=f"Meta Cloud API send (part {idx}/{len(messages)})",
            )
            logger.info(
                "Sent WhatsApp message %d/%d via Meta Cloud API (ID: %s)",
                idx,
                len(messages),
                msg_id,
            )
            message_ids.append(msg_id)

        return message_ids


def get_whatsapp_sender(provider: str | None = None) -> WhatsAppSender:
    """Instantiate the configured WhatsApp sender (`twilio`, `meta`, `evolution`, `waha`, or `baileys`)."""
    selected = (provider or os.getenv("WHATSAPP_PROVIDER", "twilio")).strip().lower()
    if selected == "twilio":
        return TwilioWhatsAppSender()
    if selected == "meta":
        return MetaCloudWhatsAppSender()
    if selected == "evolution":
        return EvolutionWhatsAppSender()
    if selected == "waha":
        return WahaWhatsAppSender()
    if selected == "baileys":
        return BaileysWhatsAppSender()
    raise ValueError(
        f"Unsupported WHATSAPP_PROVIDER={selected!r}. Choose 'twilio', 'meta', 'evolution', 'waha', or 'baileys'."
    )


def send_whatsapp_messages(
    messages: list[str],
    *,
    sender: WhatsAppSender | None = None,
) -> list[str]:
    """Send formatted messages using the configured WhatsApp sender."""
    active_sender = sender or get_whatsapp_sender()
    return active_sender.send(messages)
