"""Collector for CISA Known Exploited Vulnerabilities (KEV) catalog."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from models import NewsItem
from utils import fetch_with_retry, utc_now

logger = logging.getLogger(__name__)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_KEV_WEB_BASE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def collect_cisa_kev(
    lookback_hours: int = 24,
    *,
    now: datetime | None = None,
) -> tuple[list[NewsItem], bool]:
    """Fetch newly added vulnerabilities from the CISA KEV JSON feed.

    Since CISA KEV records only a calendar date (`YYYY-MM-DD`), entries added on
    or after `(now - lookback_hours).date()` are included; SQLite prevents repeats.
    Returns `(items, succeeded)`.
    """
    current_time = now or utc_now()
    cutoff_date = (current_time - timedelta(hours=lookback_hours)).date()

    try:
        response = fetch_with_retry(CISA_KEV_URL, timeout=25, retries=3, logger=logger)
        payload = response.json()
    except Exception as exc:  # noqa: BLE001
        logger.error("CISA KEV feed failed after retries and will be skipped: %s", exc)
        return [], False

    vulnerabilities = payload.get("vulnerabilities", [])
    items: list[NewsItem] = []

    for vuln in vulnerabilities:
        date_added_str = str(vuln.get("dateAdded", "")).strip()
        if not date_added_str:
            continue
        try:
            added_date = datetime.strptime(date_added_str, "%Y-%m-%d").date()
        except ValueError:
            continue

        if added_date < cutoff_date:
            continue

        cve_id = str(vuln.get("cveID", "")).strip()
        if not cve_id:
            continue

        vendor = str(vuln.get("vendorProject", "")).strip()
        product = str(vuln.get("product", "")).strip()
        product_label = " ".join(part for part in (vendor, product) if part) or "Unknown product"
        vuln_name = str(vuln.get("vulnerabilityName", "")).strip() or cve_id
        short_desc = str(vuln.get("shortDescription", "")).strip()
        required_action = str(vuln.get("requiredAction", "")).strip()
        due_date = str(vuln.get("dueDate", "")).strip()
        ransomware = str(vuln.get("knownRansomwareCampaignUse", "Unknown")).strip()

        concise_fix = required_action
        if len(concise_fix) > 120:
            concise_fix = concise_fix[:117].rsplit(" ", 1)[0] + "..."

        summary_parts = [short_desc]
        if required_action:
            summary_parts.append(f"Mitigation/Fix: {required_action}")
        if due_date:
            summary_parts.append(f"CISA due date: {due_date}.")
        if ransomware and ransomware.lower() != "unknown":
            summary_parts.append(f"Known ransomware campaign use: {ransomware}.")

        published_at = datetime(
            added_date.year,
            added_date.month,
            added_date.day,
            tzinfo=timezone.utc,
        )

        items.append(
            NewsItem(
                title=f"{cve_id} ({product_label}): {vuln_name}",
                link=f"{CISA_KEV_WEB_BASE}?search_api_fulltext={cve_id}",
                source="CISA KEV",
                published_at=published_at,
                summary=" ".join(part for part in summary_parts if part),
                item_type="kev",
                cve_id=cve_id,
                severity="Actively Exploited (CISA KEV)",
                affected_products=[product_label],
                fix_available=concise_fix or "See CISA KEV advisory",
                ransomware_use=ransomware,
            )
        )

    logger.info("CISA KEV: collected %d recent item(s)", len(items))
    return items, True
