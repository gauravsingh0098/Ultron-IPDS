"""Bounded SQLite persistence for ULTRON cross-alert correlation events.

Only normalized alert metadata is retained. Event retention is limited to the
correlation window, source/event counts are bounded, and the database is
owner-readable/writable on POSIX systems.
"""
from __future__ import annotations

import ipaddress
import math
import os
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from threading import RLock

from .sqlite_safety import check_schema_version, set_schema_version


_SECRET_VALUE = re.compile(
    r"(?i)(password|passwd|pwd|token|api[_-]?key|client[_-]?secret|secret)\s*[:=]\s*[^\s,;]+"
)
_AUTH_VALUE = re.compile(
    r"(?i)(authorization\s*[:=]\s*(?:basic|bearer)\s+)[^\s,;]+"
)
_COOKIE_VALUE = re.compile(r"(?i)(cookie|set-cookie)\s*[:=]\s*[^\r\n]+")


def _safe_signature(value: object) -> str:
    text = str(value or "")[:1000]
    text = _AUTH_VALUE.sub(r"\1[REDACTED]", text)
    text = _COOKIE_VALUE.sub(r"\1=[REDACTED]", text)
    text = _SECRET_VALUE.sub(r"\1=[REDACTED]", text)
    return text[:160]


class CorrelationStore:
    """SQLite-backed event window shared safely by multiple ULTRON instances."""

    SCHEMA_VERSION = 1

    def __init__(self, path: str = "logs/ultron_correlation.sqlite3"):
        if str(path) == ":memory:":
            raise ValueError("Persistent correlation storage requires a filesystem path.")
        resolved = Path(path).expanduser()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(resolved)
        self._lock = RLock()
        with self._db() as db:
            check_schema_version(db, self.SCHEMA_VERSION, "correlation store")
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS correlation_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL,
                    category TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    seen_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ultron_corr_source_time
                    ON correlation_events(source_ip, seen_at, id);
                CREATE INDEX IF NOT EXISTS idx_ultron_corr_seen
                    ON correlation_events(seen_at);
                CREATE INDEX IF NOT EXISTS idx_ultron_corr_fingerprint
                    ON correlation_events(source_ip, fingerprint, seen_at);
                """
            )
            set_schema_version(db, self.SCHEMA_VERSION)
        if os.name == "posix":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        return db

    @contextmanager
    def _db(self):
        db = self._connect()
        try:
            with db:
                yield db
        finally:
            db.close()

    def record_event(
        self, source_ip: str, category: str, event_id: str, signature: str,
        seen_at: float, window_seconds: int, max_sources: int,
        max_events_per_source: int,
    ) -> list[dict]:
        try:
            source = str(ipaddress.ip_address(source_ip))
        except ValueError:
            raise ValueError("Correlation source must be a valid IP address.") from None
        timestamp = float(seen_at)
        if not math.isfinite(timestamp):
            raise ValueError("Correlation timestamp must be finite.")
        category = str(category or "unknown")[:48]
        event_id = str(event_id or "")[:80]
        safe_signature = _safe_signature(signature)
        fingerprint = category + "\x1f" + safe_signature
        cutoff = timestamp - int(window_seconds)

        with self._lock:
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM correlation_events WHERE seen_at < ?", (cutoff,))
                duplicate = db.execute(
                    """
                    SELECT 1 FROM correlation_events
                    WHERE source_ip = ? AND fingerprint = ? AND seen_at >= ?
                    LIMIT 1
                    """,
                    (source, fingerprint, timestamp - 30),
                ).fetchone()
                if not duplicate:
                    db.execute(
                        """
                        INSERT INTO correlation_events
                            (source_ip, category, event_id, signature, fingerprint, seen_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (source, category, event_id, safe_signature, fingerprint, timestamp),
                    )
                db.execute(
                    """
                    DELETE FROM correlation_events
                    WHERE source_ip = ? AND id IN (
                        SELECT id FROM correlation_events
                        WHERE source_ip = ?
                        ORDER BY seen_at DESC, id DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (source, source, int(max_events_per_source)),
                )
                db.execute(
                    """
                    DELETE FROM correlation_events
                    WHERE source_ip NOT IN (
                        SELECT source_ip FROM correlation_events
                        GROUP BY source_ip
                        ORDER BY MAX(seen_at) DESC, MAX(id) DESC, source_ip ASC
                        LIMIT ?
                    )
                    """,
                    (int(max_sources),),
                )
                rows = db.execute(
                    """
                    SELECT seen_at, category, event_id, signature
                    FROM correlation_events
                    WHERE source_ip = ?
                    ORDER BY seen_at ASC, id ASC
                    """,
                    (source,),
                ).fetchall()
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()

        return [
            {
                "seen_at": float(row["seen_at"]),
                "category": row["category"],
                "event_id": row["event_id"],
                "signature": row["signature"],
                "fingerprint": (row["category"], row["signature"]),
            }
            for row in rows
        ]

    def status(self, now: float, window_seconds: int) -> dict:
        cutoff = float(now) - int(window_seconds)
        with self._lock, self._db() as db:
            db.execute("DELETE FROM correlation_events WHERE seen_at < ?", (cutoff,))
            row = db.execute(
                """
                SELECT COUNT(DISTINCT source_ip) AS sources,
                       COUNT(*) AS events
                FROM correlation_events
                """
            ).fetchone()
        return {"tracked_sources": int(row["sources"]), "tracked_events": int(row["events"])}

    def clear(self) -> None:
        with self._lock, self._db() as db:
            db.execute("DELETE FROM correlation_events")
