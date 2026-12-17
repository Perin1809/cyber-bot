"""RSS feed collector for cybersecurity news outlets and CISA alerts."""

from __future__ import annotations

import logging
from calendar import timegm
from datetime import datetime, timedelta, timezone

import feedparser
from dateutil import parser as date_parser

from models import NewsItem
from utils import clean_html, fetch_with_retry, normalize_url, utc_now

logger = logging.getLogger(__name__)

RSS_FEEDS: dict[str, str] = {
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
    "SecurityWeek": "https://www.securityweek.com/feed/",
    "CISA Alerts": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
}


def _parse_entry_datetime(entry: feedparser.FeedParserDict) -> datetime | None:
    """Parse an RSS/Atom entry timestamp into a UTC-aware datetime."""
    for key in ("published_parsed", "updated_parsed"):
        parsed_struct = entry.get(key)
        if parsed_struct:
            try:
                return datetime.fromtimestamp(timegm(parsed_struct), tz=timezone.utc)
            except (TypeError, ValueError, OverflowError):
                pass

    for key in ("published", "updated", "pubDate"):
        raw_value = entry.get(key)
        if raw_value:
            try:
                dt = date_parser.parse(str(raw_value))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except (ValueError, TypeError, OverflowError):
                continue

    return None


def collect_single_feed(
    source_name: str,
    feed_url: str,
    *,
    lookback_hours: int = 24,
    now: datetime | None = None,
) -> list[NewsItem]:
    """Fetch and filter a single RSS/Atom feed to items from the last `lookback_hours`."""
    current_time = now or utc_now()
    cutoff = current_time - timedelta(hours=lookback_hours)

    response = fetch_with_retry(feed_url, timeout=20, retries=3, logger=logger)
    parsed = feedparser.parse(response.content)

    if parsed.bozo and not parsed.entries:
        raise ValueError(f"Malformed feed from {source_name}: {parsed.bozo_exception}")

    items: list[NewsItem] = []
    for entry in parsed.entries:
        published_at = _parse_entry_datetime(entry)
        if published_at is None:
            continue
        if published_at < cutoff or published_at > current_time + timedelta(minutes=15):
            continue

        title = clean_html(str(entry.get("title", "")), max_length=240)
        link = normalize_url(str(entry.get("link", "")))
        if not title or not link:
            continue

        raw_summary = entry.get("summary") or entry.get("description") or ""
        if not raw_summary and entry.get("content"):
            content_list = entry.get("content", [])
            if isinstance(content_list, list) and content_list:
                raw_summary = content_list[0].get("value", "")

        summary = clean_html(str(raw_summary), max_length=600)
        items.append(
            NewsItem(
                title=title,
                link=link,
                source=source_name,
                published_at=published_at,
                summary=summary,
                item_type="news",
            )
        )

    return items


def collect_rss_news(
    lookback_hours: int = 24,
    feeds: dict[str, str] | None = None,
    now: datetime | None = None,
) -> tuple[list[NewsItem], list[str]]:
    """Collect recent news items across all configured RSS feeds.

    Returns a tuple of (collected_items, succeeded_source_names).
    Failed feeds are logged and skipped after retries.
    """
    feed_map = feeds or RSS_FEEDS
    all_items: list[NewsItem] = []
    succeeded_sources: list[str] = []

    for source_name, feed_url in feed_map.items():
        try:
            feed_items = collect_single_feed(
                source_name,
                feed_url,
                lookback_hours=lookback_hours,
                now=now,
            )
            logger.info("RSS [%s]: collected %d item(s) in last %dh", source_name, len(feed_items), lookback_hours)
            all_items.extend(feed_items)
            succeeded_sources.append(source_name)
        except Exception as exc:  # noqa: BLE001
            logger.error("RSS [%s] failed after retries and will be skipped: %s", source_name, exc)

    return all_items, succeeded_sources
