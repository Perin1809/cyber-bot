"""SQLite persistence to track already-sent news links and CVEs."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from models import NewsItem
from utils import normalize_url

logger = logging.getLogger(__name__)


class SentItemsDB:
    """Small SQLite store ensuring links and CVEs are never sent twice."""

    def __init__(self, db_path: str = "data/sent_items.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def init_db(self) -> None:
        """Create the sent_items table if it does not already exist."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sent_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT UNIQUE NOT NULL,
                    title TEXT,
                    source TEXT,
                    sent_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def is_sent(self, url: str) -> bool:
        """Return True if the normalized URL has already been sent."""
        norm = normalize_url(url)
        if not norm:
            return False
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM sent_items WHERE url = ? LIMIT 1",
                (norm,),
            ).fetchone()
        return row is not None

    def filter_unsent(self, items: list[NewsItem]) -> list[NewsItem]:
        """Return only items whose normalized URLs are not in the database."""
        if not items:
            return []
        with self._connect() as conn:
            rows = conn.execute("SELECT url FROM sent_items").fetchall()
        sent_urls = {row[0] for row in rows}

        unsent: list[NewsItem] = []
        for item in items:
            norm = normalize_url(item.link)
            if norm and norm not in sent_urls:
                unsent.append(item)
        return unsent

    def mark_sent(self, items: list[NewsItem]) -> int:
        """Record sent items in SQLite and return the number of new rows inserted."""
        if not items:
            return 0
        now_iso = datetime.now(timezone.utc).isoformat()
        records = [
            (normalize_url(item.link), item.title[:500], item.source, now_iso)
            for item in items
            if normalize_url(item.link)
        ]
        with self._connect() as conn:
            cursor = conn.executemany(
                """
                INSERT OR IGNORE INTO sent_items (url, title, source, sent_at)
                VALUES (?, ?, ?, ?)
                """,
                records,
            )
            conn.commit()
            return cursor.rowcount

    def cleanup_old(self, retain_days: int = 30) -> int:
        """Delete records older than `retain_days` to keep the database compact."""
        cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=retain_days)).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM sent_items WHERE sent_at < ?",
                (cutoff_iso,),
            )
            conn.commit()
            return cursor.rowcount
