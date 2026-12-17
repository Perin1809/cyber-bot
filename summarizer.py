"""Google Gemini AI summarizer using the google-genai Interactions API."""

from __future__ import annotations

import json
import logging
import os
import re
import textwrap

import httpx2
from google import genai

from models import CveBrief, DailyDigest, NewsBrief, NewsItem, ThreatBrief
from utils import normalize_url, retry_call

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = "gemini-4-hydrogen"
FAST_FALLBACK_GEMINI_MODEL = "gemini-3.5-flash-lite"

SYSTEM_INSTRUCTION = """You are a senior cybersecurity analyst writing a concise, factual daily WhatsApp brief.
Rules you MUST strictly follow:
1. Use ONLY the facts explicitly present in the provided news, CISA KEV, and NVD items.
2. NEVER invent or guess CVE IDs, CVSS scores, affected product names, patch/fix statuses, URLs, or attack claims.
3. Deduplicate: if multiple sources report the same story or CVE, merge them into one entry and pick the clearest source link.
4. Keep summaries short, plain-language, and accurate:
   - top_news: up to 5 most important news items (each with 2 short summary lines and exact input link).
   - active_threats: active ransomware, malware, phishing, data leaks, or zero-day attacks explicitly mentioned in the input (up to 6).
   - serious_cves: serious CVEs (CVSS >= 7.0 or CISA KEV) explicitly present in the input (up to 6). State exact CVE ID, severity/score, affected product, and whether a fix/patch/mitigation is available according to the input.
   - tip_of_the_day: one simple, practical cybersecurity safety tip (1-2 sentences).
5. If a section has no matching items in the input, return an empty list [] for that section."""


def _serialize_items_for_prompt(items: list[NewsItem]) -> str:
    """Format a balanced selection of news, KEV, and CVE items into compact JSON for Gemini."""
    news_items = sorted(
        [i for i in items if i.item_type == "news"],
        key=lambda x: x.published_at.timestamp(),
        reverse=True,
    )[:25]
    kev_items = sorted(
        [i for i in items if i.item_type == "kev"],
        key=lambda x: x.published_at.timestamp(),
        reverse=True,
    )[:10]
    cve_items = sorted(
        [i for i in items if i.item_type == "cve"],
        key=lambda x: (x.cvss_score or 0.0, x.published_at.timestamp()),
        reverse=True,
    )[:10]

    prioritized = news_items + kev_items + cve_items

    payload = []
    for item in prioritized:
        record: dict[str, object] = {
            "type": item.item_type,
            "source": item.source,
            "title": item.title,
            "link": item.link,
            "published_utc": item.published_at.strftime("%Y-%m-%d %H:%M UTC"),
            "summary": item.summary,
        }
        if item.cve_id:
            record["cve_id"] = item.cve_id
        if item.cvss_score is not None:
            record["cvss_score"] = item.cvss_score
        if item.severity:
            record["severity"] = item.severity
        if item.affected_products:
            record["affected_products"] = item.affected_products
        if item.fix_available:
            record["fix_available"] = item.fix_available
        if item.ransomware_use:
            record["ransomware_use"] = item.ransomware_use
        payload.append(record)

    return json.dumps(payload, ensure_ascii=False, indent=2)


def _validate_digest_grounding(digest: DailyDigest, items: list[NewsItem]) -> DailyDigest:
    """Ensure every link and CVE ID returned by the AI exists in the collected input."""
    url_map: dict[str, NewsItem] = {normalize_url(item.link): item for item in items}
    known_cves: set[str] = set()
    for item in items:
        if item.cve_id:
            known_cves.add(item.cve_id.upper())
        for match in re.findall(r"CVE-\d{4}-\d{4,}", f"{item.title} {item.summary}", re.IGNORECASE):
            known_cves.add(match.upper())

    valid_news: list[NewsBrief] = []
    for entry in digest.top_news[:5]:
        norm = normalize_url(entry.link)
        if norm in url_map:
            entry.link = url_map[norm].link
            valid_news.append(entry)

    valid_threats: list[ThreatBrief] = []
    for entry in digest.active_threats[:6]:
        norm = normalize_url(entry.link)
        if norm in url_map:
            entry.link = url_map[norm].link
            valid_threats.append(entry)

    valid_cves: list[CveBrief] = []
    for entry in digest.serious_cves[:6]:
        norm = normalize_url(entry.link)
        cve_upper = entry.cve_id.strip().upper()
        if norm in url_map and cve_upper in known_cves:
            entry.cve_id = cve_upper
            entry.link = url_map[norm].link
            valid_cves.append(entry)

    return DailyDigest(
        top_news=valid_news,
        active_threats=valid_threats,
        serious_cves=valid_cves,
        tip_of_the_day=digest.tip_of_the_day.strip(),
    )


def build_fallback_digest(items: list[NewsItem]) -> DailyDigest:
    """Build a strictly factual digest without AI if Gemini is unavailable."""
    news_items = [i for i in items if i.item_type == "news"]
    threat_keywords = ("ransomware", "malware", "phishing", "leak", "breach", "zero-day", "0-day", "exploit", "trojan", "botnet")

    top_news: list[NewsBrief] = []
    for item in news_items[:5]:
        text = item.summary or item.title
        wrapped = textwrap.wrap(text, width=105)
        line1 = wrapped[0] if wrapped else item.title[:105]
        line2 = wrapped[1] if len(wrapped) > 1 else f"Reported by {item.source}."
        top_news.append(
            NewsBrief(
                title=item.title[:120],
                summary_line1=line1,
                summary_line2=line2,
                link=item.link,
                source=item.source,
            )
        )

    active_threats: list[ThreatBrief] = []
    for item in news_items:
        blob = f"{item.title} {item.summary}".lower()
        matched = next((kw for kw in threat_keywords if kw in blob), None)
        if matched:
            category = {
                "ransomware": "Ransomware",
                "malware": "Malware",
                "trojan": "Malware",
                "botnet": "Malware",
                "phishing": "Phishing",
                "leak": "Data Leak",
                "breach": "Data Leak",
                "zero-day": "Zero-Day",
                "0-day": "Zero-Day",
                "exploit": "Zero-Day",
            }.get(matched, "Threat")
            active_threats.append(
                ThreatBrief(
                    category=category,
                    summary=item.title[:160],
                    link=item.link,
                )
            )
        if len(active_threats) >= 5:
            break

    kev_items = [i for i in items if i.item_type == "kev"][:3]
    nvd_items = sorted(
        [i for i in items if i.item_type == "cve"],
        key=lambda x: x.cvss_score or 0.0,
        reverse=True,
    )[:3]
    vuln_items = kev_items + nvd_items
    serious_cves: list[CveBrief] = []
    for item in vuln_items[:6]:
        sev = (
            f"{item.severity} ({item.cvss_score:.1f})"
            if item.cvss_score is not None and item.severity
            else (item.severity or "High")
        )
        product = ", ".join(item.affected_products) if item.affected_products else "See advisory"
        raw_summary = item.summary or item.title
        if len(raw_summary) > 160:
            raw_summary = raw_summary[:157].rsplit(" ", 1)[0] + "..."
        serious_cves.append(
            CveBrief(
                cve_id=item.cve_id or "Unknown CVE",
                severity=sev,
                product=product,
                fix_available=item.fix_available or "Check vendor advisory",
                summary=raw_summary,
                link=item.link,
            )
        )

    return DailyDigest(
        top_news=top_news,
        active_threats=active_threats,
        serious_cves=serious_cves,
        tip_of_the_day="Enable multi-factor authentication (MFA) and apply vendor security patches promptly, especially for internet-facing software.",
    )


def summarize_items(
    items: list[NewsItem],
    *,
    api_key: str | None = None,
    model: str | None = None,
    allow_fallback: bool = True,
) -> DailyDigest:
    """Summarize collected cybersecurity items into a structured DailyDigest using Gemini."""
    if not items:
        return DailyDigest(
            top_news=[],
            active_threats=[],
            serious_cves=[],
            tip_of_the_day="Keep your OS, browsers, and critical apps updated and verify suspicious links before clicking.",
        )

    resolved_key = (api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")).strip()
    resolved_model = (model if model is not None else os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)).strip() or DEFAULT_GEMINI_MODEL

    if not resolved_key:
        if allow_fallback:
            logger.warning("GEMINI_API_KEY is not set; using factual non-AI fallback digest.")
            return build_fallback_digest(items)
        raise RuntimeError("GEMINI_API_KEY is missing. Set it in your .env file.")

    http_client = httpx2.Client(
        transport=httpx2.HTTPTransport(local_address="0.0.0.0"),
        timeout=45.0,
    )
    client = genai.Client(api_key=resolved_key, http_options={"httpx_client": http_client})
    prompt = (
        "Analyze the following cybersecurity items collected over the last 24 hours "
        "and produce a concise, factual daily brief JSON matching the schema.\n\n"
        f"INPUT ITEMS:\n{_serialize_items_for_prompt(items)}"
    )

    candidate_models = [resolved_model]
    if resolved_model != FAST_FALLBACK_GEMINI_MODEL:
        candidate_models.append(FAST_FALLBACK_GEMINI_MODEL)

    try:
        last_exc: Exception | None = None
        for model_name in candidate_models:
            def _call_gemini(target_model: str = model_name) -> DailyDigest:
                interaction = client.interactions.create(
                    model=target_model,
                    input=prompt,
                    system_instruction=SYSTEM_INSTRUCTION,
                    generation_config={"temperature": 0.1},
                    response_format={
                        "type": "text",
                        "mime_type": "application/json",
                        "schema": DailyDigest.model_json_schema(),
                    },
                )
                if not interaction.output_text:
                    raise ValueError("Gemini returned an empty response.")
                parsed = DailyDigest.model_validate_json(interaction.output_text)
                return _validate_digest_grounding(parsed, items)

            try:
                digest = retry_call(
                    _call_gemini,
                    retries=2,
                    base_delay=2.0,
                    logger=logger,
                    operation_name=f"Gemini ({model_name}) summarization",
                )
                logger.info("Gemini summarization succeeded using model '%s'.", model_name)
                return digest
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                logger.warning("Gemini model '%s' failed: %s", model_name, exc)

        if allow_fallback:
            logger.error(
                "Gemini summarization failed after retries (%s). Falling back to deterministic summary.",
                last_exc,
            )
            return build_fallback_digest(items)
        assert last_exc is not None
        raise last_exc
    finally:
        http_client.close()
