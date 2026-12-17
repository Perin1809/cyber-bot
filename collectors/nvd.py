"""Collector for high/critical CVEs from the NVD 2.0 REST API."""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

from dateutil import parser as date_parser

from models import NewsItem
from utils import fetch_with_retry, utc_now

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_BASE = "https://nvd.nist.gov/vuln/detail"


def _extract_cvss(metrics: dict) -> tuple[float | None, str | None]:
    """Return the highest-priority CVSS baseScore and baseSeverity."""
    for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(metric_key) or []
        if not entries:
            continue
        # Prefer Primary source when available.
        ordered = sorted(entries, key=lambda e: 0 if e.get("type") == "Primary" else 1)
        cvss_data = ordered[0].get("cvssData", {})
        score = cvss_data.get("baseScore")
        severity = cvss_data.get("baseSeverity")
        if score is not None:
            return float(score), str(severity or "").upper() or None
    return None, None


def _extract_products(cve: dict, limit: int = 4) -> list[str]:
    """Extract readable vendor/product names from NVD CPE configurations."""
    products: list[str] = []
    seen: set[str] = set()
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = str(match.get("criteria", ""))
                parts = criteria.split(":")
                if len(parts) >= 5:
                    vendor = parts[3].replace("_", " ").strip()
                    product = parts[4].replace("_", " ").strip()
                    if vendor in ("*", "-") and product in ("*", "-"):
                        continue
                    label = " ".join(p for p in (vendor, product) if p and p not in ("*", "-")).title()
                    if label and label.lower() not in seen:
                        seen.add(label.lower())
                        products.append(label)
                        if len(products) >= limit:
                            return products
    return products


def _infer_fix_status(cve: dict) -> str:
    """Check NVD reference tags to report whether a patch or advisory is listed."""
    tags: set[str] = set()
    for ref in cve.get("references") or []:
        for tag in ref.get("tags") or []:
            tags.add(str(tag).lower())

    if "patch" in tags:
        return "Yes (patch referenced)"
    if "mitigation" in tags:
        return "Mitigation referenced"
    if "vendor advisory" in tags:
        return "Vendor advisory listed"
    return "Check vendor advisory"


def collect_nvd_cves(
    lookback_hours: int = 24,
    *,
    min_cvss: float = 7.0,
    api_key: str | None = None,
    now: datetime | None = None,
) -> tuple[list[NewsItem], bool]:
    """Query NVD API 2.0 for CVEs published in the last `lookback_hours` with CVSS >= `min_cvss`.

    Returns `(items, succeeded)`.
    """
    current_time = now or utc_now()
    start_time = current_time - timedelta(hours=lookback_hours)

    start_iso = start_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end_iso = current_time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    resolved_key = api_key if api_key is not None else os.getenv("NVD_API_KEY", "").strip()
    headers = {"apiKey": resolved_key} if resolved_key else None

    items: list[NewsItem] = []
    start_index = 0
    results_per_page = 100
    max_pages = 3

    try:
        for _ in range(max_pages):
            params: dict[str, str | int] = {
                "pubStartDate": start_iso,
                "pubEndDate": end_iso,
                "resultsPerPage": results_per_page,
                "startIndex": start_index,
            }
            response = fetch_with_retry(
                NVD_API_URL,
                params=params,
                headers=headers,
                timeout=30,
                retries=3,
                logger=logger,
            )
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])
            for entry in vulnerabilities:
                cve = entry.get("cve", {})
                cve_id = str(cve.get("id", "")).strip()
                if not cve_id:
                    continue

                score, severity = _extract_cvss(cve.get("metrics", {}))
                if score is None or score < min_cvss:
                    continue

                descriptions = cve.get("descriptions") or []
                desc_en = next(
                    (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                    "",
                )
                desc_en = " ".join(str(desc_en).split())
                if len(desc_en) > 500:
                    desc_en = desc_en[:497].rsplit(" ", 1)[0] + "..."

                pub_raw = cve.get("published")
                try:
                    pub_dt = date_parser.parse(str(pub_raw))
                    if pub_dt.tzinfo is None:
                        pub_dt = pub_dt.replace(tzinfo=timezone.utc)
                    pub_dt = pub_dt.astimezone(timezone.utc)
                except (ValueError, TypeError):
                    pub_dt = current_time

                products = _extract_products(cve)
                fix_status = _infer_fix_status(cve)

                items.append(
                    NewsItem(
                        title=f"{cve_id} (CVSS {score:.1f} {severity or ''})".strip(),
                        link=f"{NVD_DETAIL_BASE}/{cve_id}",
                        source="NVD",
                        published_at=pub_dt,
                        summary=desc_en,
                        item_type="cve",
                        cve_id=cve_id,
                        cvss_score=score,
                        severity=severity or ("CRITICAL" if score >= 9.0 else "HIGH"),
                        affected_products=products,
                        fix_available=fix_status,
                    )
                )

            total_results = int(data.get("totalResults", 0))
            start_index += len(vulnerabilities)
            if start_index >= total_results or not vulnerabilities:
                break
    except Exception as exc:  # noqa: BLE001
        logger.error("NVD API failed after retries and will be skipped: %s", exc)
        return [], False

    # Prioritize highest CVSS score first.
    items.sort(key=lambda x: x.cvss_score or 0.0, reverse=True)
    logger.info("NVD: collected %d CVE(s) with CVSS >= %.1f", len(items), min_cvss)
    return items, True
