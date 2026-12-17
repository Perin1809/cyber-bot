"""Main entrypoint and APScheduler runner for the Cyber Security Daily Brief WhatsApp bot."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from zoneinfo import ZoneInfo

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
from dotenv import load_dotenv

from collectors import collect_cisa_kev, collect_nvd_cves, collect_rss_news
from db import SentItemsDB
from formatter import WHATSAPP_MAX_CHARS, build_whatsapp_messages
from sender import send_whatsapp_messages
from summarizer import summarize_items
from utils import deduplicate_items, setup_logging

logger = logging.getLogger("cyber_bot.main")


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        logger.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        logger.warning("Invalid float for %s=%r; using default %.1f", name, raw, default)
        return default


def run_daily_brief(*, dry_run: bool = False, ignore_history: bool = False) -> list[str]:
    """Execute the full collect -> deduplicate -> summarize -> format -> send pipeline."""
    lookback_hours = _env_int("LOOKBACK_HOURS", 24)
    min_cvss = _env_float("NVD_MIN_CVSS", 7.0)
    timezone_name = os.getenv("TIMEZONE", "Asia/Kolkata").strip() or "Asia/Kolkata"
    max_chars = _env_int("MAX_MESSAGE_CHARS", WHATSAPP_MAX_CHARS)
    db_path = os.getenv("DB_PATH", "data/sent_items.db").strip() or "data/sent_items.db"

    logger.info("Starting Cyber Security Daily Brief run (lookback=%dh, dry_run=%s)...", lookback_hours, dry_run)

    # 1. Collect from all sources (each collector retries internally and skips on failure).
    rss_items, active_sources = collect_rss_news(lookback_hours=lookback_hours)
    kev_items, kev_ok = collect_cisa_kev(lookback_hours=lookback_hours)
    if kev_ok:
        active_sources.append("CISA KEV")
    nvd_items, nvd_ok = collect_nvd_cves(lookback_hours=lookback_hours, min_cvss=min_cvss)
    if nvd_ok:
        active_sources.append(f"NVD (CVSS >= {min_cvss:.1f})")

    combined_items = rss_items + kev_items + nvd_items
    logger.info("Collected %d raw item(s) across %d active source(s).", len(combined_items), len(active_sources))

    # 2. Deduplicate across sources.
    deduped_items = deduplicate_items(combined_items)
    logger.info("After cross-source deduplication: %d unique item(s).", len(deduped_items))

    # 3. Filter out previously sent links via SQLite.
    db = SentItemsDB(db_path)
    if ignore_history:
        unsent_items = deduped_items
        logger.info("Ignoring SQLite history; keeping all %d item(s).", len(unsent_items))
    else:
        unsent_items = db.filter_unsent(deduped_items)
        logger.info(
            "After SQLite sent-history filter: %d new item(s) (%d already sent skipped).",
            len(unsent_items),
            len(deduped_items) - len(unsent_items),
        )

    # 4. Summarize with Google Gemini AI (falls back cleanly if unavailable).
    digest = summarize_items(unsent_items, allow_fallback=True)

    # 5. Format WhatsApp message(s) within 4096-char limit.
    messages = build_whatsapp_messages(
        digest,
        sources=active_sources,
        timezone_name=timezone_name,
        max_length=max_chars,
    )

    separator = "=" * 60
    print(f"\n{separator}\nGENERATED WHATSAPP BRIEF ({len(messages)} message(s))\n{separator}")
    for idx, msg in enumerate(messages, start=1):
        print(f"\n--- Message {idx}/{len(messages)} ({len(msg)} chars) ---\n{msg}")
    print(f"\n{separator}\n")

    # 6. Send via Twilio and persist sent links.
    if dry_run:
        logger.info("Dry-run enabled: skipping Twilio delivery and SQLite write.")
        return messages

    sids = send_whatsapp_messages(messages)
    logger.info("Successfully delivered %d WhatsApp message(s): %s", len(sids), ", ".join(sids))

    inserted = db.mark_sent(unsent_items)
    pruned = db.cleanup_old(retain_days=30)
    logger.info("SQLite updated: %d new link(s) recorded, %d old row(s) pruned.", inserted, pruned)

    return messages


def _ensure_baileys_linked_on_boot() -> None:
    """In cloud deployments (Railway/Render), request a WhatsApp pairing code if not linked yet."""
    provider = os.getenv("WHATSAPP_PROVIDER", "twilio").strip().lower()
    if provider != "baileys":
        return

    auth_dir = Path(os.getenv("BAILEYS_AUTH_DIR", "data/baileys_auth").strip() or "data/baileys_auth")
    creds_path = auth_dir / "creds.json"
    if creds_path.exists():
        try:
            creds = json.loads(creds_path.read_text(encoding="utf-8"))
            if creds.get("registered") or creds.get("account"):
                return
        except Exception:
            pass

    raw_to = os.getenv("WHATSAPP_TO", "").strip()
    digits = re.sub(r"\D", "", raw_to)
    if not digits:
        logger.warning("Baileys auth missing and WHATSAPP_TO is empty; skipping auto-pair.")
        return

    node_bin = os.getenv("NODE_BIN", "").strip() or shutil.which("node") or r"C:\Program Files\nodejs\node.exe"
    script_path = Path(__file__).resolve().parent / "wa_bridge" / "send.mjs"
    if not script_path.exists():
        return

    logger.info("Baileys session not linked yet. Requesting pairing code for %s...", digits)
    subprocess.run([node_bin, str(script_path), "--pair", digits], check=False)


def start_scheduler() -> None:
    """Start APScheduler blocking scheduler for daily 7:30 AM Asia/Kolkata execution."""
    _ensure_baileys_linked_on_boot()
    if os.getenv("RUN_TEST_ON_BOOT", "").strip() == "1":
        try:
            run_daily_brief(ignore_history=True)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Initial RUN_TEST_ON_BOOT run failed: %s", exc)

    timezone_name = os.getenv("TIMEZONE", "Asia/Kolkata").strip() or "Asia/Kolkata"
    hour = _env_int("SCHEDULE_HOUR", 7)
    minute = _env_int("SCHEDULE_MINUTE", 30)
    tz = ZoneInfo(timezone_name)

    scheduler = BlockingScheduler(timezone=tz)
    trigger = CronTrigger(hour=hour, minute=minute, timezone=tz)

    scheduler.add_job(
        run_daily_brief,
        trigger=trigger,
        id="cyber_daily_brief",
        name="Cyber Security Daily Brief",
        misfire_grace_time=3600,
        coalesce=True,
        max_instances=1,
    )

    def _shutdown(signum: int, _frame: object) -> None:
        logger.info("Received signal %d; shutting down scheduler...", signum)
        scheduler.shutdown(wait=False)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    logger.info(
        "Scheduler started. Cyber Security Daily Brief will run daily at %02d:%02d (%s).",
        hour,
        minute,
        timezone_name,
    )
    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        logger.info("Scheduler stopped.")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Cyber Security Daily Brief WhatsApp Bot",
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Run the daily brief immediately and send the WhatsApp message right now.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run once and exit (recommended for GitHub Actions or system cron).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Collect, summarize, and print the message without sending via Twilio or saving to SQLite.",
    )
    parser.add_argument(
        "--ignore-history",
        action="store_true",
        help="Include items even if their links were previously recorded in SQLite.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Application entrypoint."""
    load_dotenv()

    log_file = os.getenv("LOG_FILE", "logs/cyber_bot.log").strip() or "logs/cyber_bot.log"
    log_level = os.getenv("LOG_LEVEL", "INFO").strip() or "INFO"
    setup_logging(log_file=log_file, level=log_level)

    args = parse_args(argv)

    if args.test or args.once or args.dry_run:
        try:
            run_daily_brief(dry_run=args.dry_run, ignore_history=args.ignore_history)
            return 0
        except Exception as exc:  # noqa: BLE001
            logger.exception("Daily brief run failed: %s", exc)
            return 1

    start_scheduler()
    return 0


if __name__ == "__main__":
    sys.exit(main())
