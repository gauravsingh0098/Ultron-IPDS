"""Bounded analyst-reviewed case memory for ULTRON.

Only explicit analyst-reviewed outcomes are persisted. Raw packet payloads,
credentials, command lines and arbitrary file contents are never accepted.
This store is advisory context: it cannot authorize or execute response actions.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from pathlib import Path
from threading import RLock

from .sqlite_safety import check_schema_version, set_schema_version


class CaseMemoryStore:
    """Append-only, bounded SQLite memory for reviewed SOC case outcomes."""

    VERDICTS = {"true_positive", "false_positive", "benign", "undetermined"}
    MAX_RECORDS = 10_000
    RETENTION_SECONDS = 365 * 24 * 60 * 60
    SCHEMA_VERSION = 1

    def __init__(self, path="logs/ultron_case_memory.sqlite3", clock=time.time):
        self.path = str(path)
        if self.path == ":memory:":
            raise ValueError("Case memory requires a persistent filesystem database.")
        self.clock = clock
        self._lock = RLock()
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA journal_mode=WAL")
        return db

    @staticmethod
    def _clean(value, limit):
        text = str(value or "")
        text = "".join(ch for ch in text if ch.isprintable())
        text = re.sub(r"(?i)(authorization\s*[:=]\s*(?:basic|bearer)\s+)[^\s,;]+", r"\1[REDACTED]", text)
        text = re.sub(r"(?i)(password|passwd|pwd|token|api[_-]?key|secret)\s*[:=]\s*[^&\s,;]+", r"\1=[REDACTED]", text)
        text = re.sub(r"(?i)(cookie|set-cookie)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]", text)
        return text[:limit]

    def _initialize(self):
        db = self._connect()
        try:
            check_schema_version(db, self.SCHEMA_VERSION, "case memory store")
            db.execute("""CREATE TABLE IF NOT EXISTS reviewed_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                verdict TEXT NOT NULL,
                analyst TEXT NOT NULL,
                summary TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                evidence_refs_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_reviewed_cases_incident ON reviewed_cases(incident_id, created_at DESC)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_reviewed_cases_verdict ON reviewed_cases(verdict, created_at DESC)")
            set_schema_version(db, self.SCHEMA_VERSION)
            db.commit()
        finally:
            db.close()
        if os.name == "posix" and self.path != ":memory:":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def record_reviewed_outcome(self, incident_id, verdict, analyst, summary,
                                tags=None, evidence_refs=None):
        """Persist an explicit human-reviewed outcome; never accepts raw evidence."""
        incident_id = self._clean(incident_id, 80).strip()
        verdict = str(verdict or "").strip().lower()
        analyst = self._clean(analyst, 80).strip()
        summary = self._clean(summary, 1000).strip()
        if not incident_id:
            raise ValueError("A valid incident ID is required.")
        if verdict not in self.VERDICTS:
            raise ValueError("Unsupported reviewed-case verdict.")
        if not analyst or not summary:
            raise ValueError("Analyst identity and a concise review summary are required.")
        if tags is None:
            tags = []
        if evidence_refs is None:
            evidence_refs = []
        if not isinstance(tags, list) or not isinstance(evidence_refs, list):
            raise ValueError("Tags and evidence references must be lists.")
        safe_tags = sorted({self._clean(x, 40).strip().lower() for x in tags[:12] if self._clean(x, 40).strip()})
        safe_refs = [self._clean(x, 160).strip() for x in evidence_refs[:20] if self._clean(x, 160).strip()]
        now = float(self.clock())
        db = self._connect()
        try:
            with db:
                db.execute("DELETE FROM reviewed_cases WHERE created_at < ?", (now - self.RETENTION_SECONDS,))
                count = db.execute("SELECT COUNT(*) FROM reviewed_cases").fetchone()[0]
                if count >= self.MAX_RECORDS:
                    db.execute("DELETE FROM reviewed_cases WHERE id IN (SELECT id FROM reviewed_cases ORDER BY created_at ASC LIMIT ?)",
                               (max(1, count - self.MAX_RECORDS + 1),))
                cursor = db.execute(
                    """INSERT INTO reviewed_cases
                       (incident_id, verdict, analyst, summary, tags_json, evidence_refs_json, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (incident_id, verdict, analyst, summary, json.dumps(safe_tags),
                     json.dumps(safe_refs), now),
                )
                record_id = int(cursor.lastrowid)
        finally:
            db.close()
        return self.get(record_id)

    def get(self, record_id):
        db = self._connect()
        try:
            row = db.execute("SELECT * FROM reviewed_cases WHERE id=?", (int(record_id),)).fetchone()
            return self._decode(row) if row else None
        finally:
            db.close()

    @staticmethod
    def _decode(row):
        return {
            "id": int(row["id"]),
            "incident_id": row["incident_id"],
            "verdict": row["verdict"],
            "analyst": row["analyst"],
            "summary": row["summary"],
            "tags": json.loads(row["tags_json"]),
            "evidence_refs": json.loads(row["evidence_refs_json"]),
            "created_at": float(row["created_at"]),
            "authority": "analyst_reviewed_context_only",
        }

    def search(self, query="", verdict=None, limit=20):
        """Return bounded reviewed context; results are not an automated verdict."""
        if verdict is not None and verdict not in self.VERDICTS:
            raise ValueError("Unsupported reviewed-case verdict filter.")
        query = self._clean(query, 120).strip().lower()
        limit = max(1, min(50, int(limit)))
        db = self._connect()
        try:
            sql = "SELECT * FROM reviewed_cases"
            args = []
            if verdict:
                sql += " WHERE verdict=?"
                args.append(verdict)
            sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
            args.append(limit)
            rows = db.execute(sql, args).fetchall()
            results = [self._decode(row) for row in rows]
        finally:
            db.close()
        if query:
            results = [item for item in results if query in " ".join(
                [item["incident_id"], item["summary"], item["analyst"], *item["tags"], *item["evidence_refs"]]
            ).lower()]
        return {
            "records": results[:limit],
            "count": min(len(results), limit),
            "query": query,
            "verdict_filter": verdict,
            "authority": "analyst_reviewed_context_only",
            "warning": "Historical similarity is context, not proof that a new event has the same cause or verdict.",
        }

    def status(self):
        db = self._connect()
        try:
            count = int(db.execute("SELECT COUNT(*) FROM reviewed_cases").fetchone()[0])
        finally:
            db.close()
        return {
            "available": True,
            "records": count,
            "maximum_records": self.MAX_RECORDS,
            "retention_days": 365,
            "write_policy": "explicit_analyst_review_only",
            "authority": "context_only_no_response_authority",
        }
