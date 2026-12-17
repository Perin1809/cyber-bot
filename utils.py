"""Logging, HTTP retry helpers, date parsing, HTML cleaning, and deduplication."""

from __future__ import annotations

import html
import logging
import random
import re
import sys
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Callable, TypeVar
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

from models import NewsItem

T = TypeVar("T")

USER_AGENT = "CyberSecDailyBriefBot/1.0 (+https://github.com/cyber-bot)"
RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
TRACKING_QUERY_PARAMS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "ref",
    "fbclid",
    "gclid",
}
STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "by",
    "for",
    "from",
    "in",
    "into",
    "is",
    "new",
    "of",
    "on",
    "or",
    "over",
    "the",
    "to",
    "via",
    "with",
}


def setup_logging(log_file: str = "logs/cyber_bot.log", level: str = "INFO") -> logging.Logger:
    """Configure root logger to write to both console and a rotating log file."""
    # Ensure Windows consoles don't fail on emoji output.
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    numeric_level = getattr(logging, level.upper(), logging.INFO)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)
    root_logger.handlers.clear()

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(numeric_level)
    console_handler.setFormatter(formatter)

    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(numeric_level)
    file_handler.setFormatter(formatter)

    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)

    return logging.getLogger("cyber_bot")


def retry_call(
    func: Callable[[], T],
    *,
    retries: int = 3,
    base_delay: float = 1.5,
    logger: logging.Logger | None = None,
    operation_name: str = "operation",
) -> T:
    """Execute `func` with exponential backoff retries on failure."""
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            return func()
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            if attempt >= retries:
                break
            sleep_seconds = base_delay * (2 ** (attempt - 1)) + random.uniform(0, 0.5)
            if logger:
                logger.warning(
                    "%s failed (attempt %d/%d): %s. Retrying in %.1fs...",
                    operation_name,
                    attempt,
                    retries,
                    exc,
                    sleep_seconds,
                )
            time.sleep(sleep_seconds)

    assert last_error is not None
    raise last_error


def fetch_with_retry(
    url: str,
    *,
    params: dict[str, str | int] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    retries: int = 3,
    logger: logging.Logger | None = None,
) -> requests.Response:
    """Perform an HTTP GET request with retries and backoff."""
    merged_headers = {"User-Agent": USER_AGENT}
    if headers:
        merged_headers.update(headers)

    def _do_get() -> requests.Response:
        response = requests.get(
            url,
            params=params,
            headers=merged_headers,
            timeout=timeout,
        )
        if response.status_code in RETRYABLE_STATUS_CODES:
            raise requests.HTTPError(
                f"HTTP {response.status_code} from {url}",
                response=response,
            )
        response.raise_for_status()
        return response

    return retry_call(
        _do_get,
        retries=retries,
        base_delay=2.0,
        logger=logger,
        operation_name=f"GET {url}",
    )


def normalize_url(url: str) -> str:
    """Strip tracking query parameters, fragments, and trailing slashes for deduplication."""
    raw = url.strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    clean_query = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in TRACKING_QUERY_PARAMS
    ]
    path = parsed.path.rstrip("/") or "/"
    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            path,
            parsed.params,
            urlencode(clean_query),
            "",
        )
    )


def clean_html(raw_html: str, max_length: int = 600) -> str:
    """Convert HTML snippet to clean plain text and truncate cleanly."""
    if not raw_html:
        return ""
    text = BeautifulSoup(raw_html, "html.parser").get_text(separator=" ", strip=True)
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_length:
        text = text[: max_length - 3].rsplit(" ", 1)[0] + "..."
    return text


def _title_tokens(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", title.lower())
    return {w for w in words if len(w) > 2 and w not in STOPWORDS}


def _are_titles_similar(title_a: str, title_b: str, threshold: float = 0.6) -> bool:
    tokens_a = _title_tokens(title_a)
    tokens_b = _title_tokens(title_b)
    if not tokens_a or not tokens_b:
        return title_a.strip().lower() == title_b.strip().lower()
    intersection = len(tokens_a & tokens_b)
    union = len(tokens_a | tokens_b)
    jaccard = intersection / union if union else 0.0
    if jaccard >= threshold:
        return True
    # Also catch same CVE mentioned in multiple headlines.
    cves_a = set(re.findall(r"cve-\d{4}-\d{4,}", title_a.lower()))
    cves_b = set(re.findall(r"cve-\d{4}-\d{4,}", title_b.lower()))
    if cves_a and cves_b and (cves_a & cves_b):
        return True
    return False


def deduplicate_items(items: list[NewsItem]) -> list[NewsItem]:
    """Remove duplicate URLs and near-duplicate news headlines across sources."""
    unique_items: list[NewsItem] = []
    seen_urls: set[str] = set()

    # Prefer items with richer summaries / CISA / NVD details, newest first.
    sorted_items = sorted(items, key=lambda x: x.published_at, reverse=True)

    for item in sorted_items:
        norm_url = normalize_url(item.link)
        if not norm_url or norm_url in seen_urls:
            continue

        # Keep distinct CVE/KEV records separate from general news unless exact same URL/CVE item type.
        is_duplicate = False
        for existing in unique_items:
            if item.item_type == "news" and existing.item_type == "news":
                if _are_titles_similar(item.title, existing.title):
                    is_duplicate = True
                    break
            elif (
                item.cve_id
                and existing.cve_id
                and item.cve_id == existing.cve_id
                and item.item_type == existing.item_type
            ):
                is_duplicate = True
                break

        if not is_duplicate:
            item.link = norm_url
            seen_urls.add(norm_url)
            unique_items.append(item)

    return unique_items


def utc_now() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(timezone.utc)
