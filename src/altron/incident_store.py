"""Persistent SQLite storage for ULTRON incidents, investigations, and actions.

The store is deliberately independent of the UI and AI providers. It uses one
thread-safe connection, bounded query sizes, parameterized SQL, and JSON
snapshots so the incident schema can evolve without losing older records.
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any

from .sqlite_safety import check_schema_version, set_schema_version


class IncidentStore:
    """Thread-safe persistence layer for defensive security case records."""

    SCHEMA_VERSION = 1

    STATUSES = {
        "open", "investigating", "contained", "resolved",
        "closed", "false_positive",
    }

    def __init__(self, path: str = "logs/ultron_incidents.sqlite3"):
        self.path = str(path)
        if self.path != ":memory:":
            resolved_path = Path(self.path).expanduser()
            resolved_path.parent.mkdir(parents=True, exist_ok=True)
            self.path = str(resolved_path)
        self._lock = RLock()
        self._conn = sqlite3.connect(
            self.path, timeout=10, check_same_thread=False
        )
        if os.name == "posix" and self.path != ":memory:":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                # The database remains usable; deployment permissions should
                # still be reviewed if the filesystem rejects chmod.
                pass
        self._conn.row_factory = sqlite3.Row
        try:
            with self._lock:
                self._conn.execute("PRAGMA foreign_keys = ON")
                self._conn.execute("PRAGMA busy_timeout = 10000")
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._initialize()
        except Exception:
            self._conn.close()
            raise

    def _initialize(self) -> None:
        check_schema_version(self._conn, self.SCHEMA_VERSION, "incident store")
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    threat_score REAL NOT NULL,
                    status TEXT NOT NULL,
                    decision TEXT,
                    payload_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_ultron_incidents_created
                    ON incidents(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_ultron_incidents_status
                    ON incidents(status, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_ultron_incidents_source
                    ON incidents(source_ip, created_at DESC);

                CREATE TABLE IF NOT EXISTS investigations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(id),
                    created_at TEXT NOT NULL,
                    result_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ultron_investigations_incident
                    ON investigations(incident_id, id DESC);

                CREATE TABLE IF NOT EXISTS response_actions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(id),
                    created_at TEXT NOT NULL,
                    action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ultron_actions_incident
                    ON response_actions(incident_id, id DESC);
                """
            )
            set_schema_version(self._conn, self.SCHEMA_VERSION)

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    def create_incident(self, incident: dict) -> dict:
        if not isinstance(incident, dict):
            raise ValueError("Incident must be an object.")
        incident_id = str(incident.get("id") or "").strip()
        if not incident_id or len(incident_id) > 80:
            raise ValueError("Incident ID is invalid.")
        timestamp = str(incident.get("timestamp") or "")
        source_ip = str(incident.get("source_ip") or "unknown")[:64]
        severity = str(incident.get("severity") or "INFO")[:16]
        category = str(incident.get("category") or "")[:80]
        signature = str(incident.get("signature") or "")[:300]
        try:
            score = max(0.0, min(100.0, float(incident.get("threat_score", 0))))
        except (TypeError, ValueError):
            score = 0.0
        payload = dict(incident)
        payload["threat_score"] = score
        payload.setdefault("updated_at", timestamp)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO incidents
                    (id, created_at, updated_at, source_ip, severity, category,
                     signature, threat_score, status, decision, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id, timestamp, timestamp, source_ip, severity,
                    category, signature, score,
                    str(incident.get("status") or "open"),
                    incident.get("decision"), self._json(payload),
                ),
            )
        return payload

    def get_incident(self, incident_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM incidents WHERE id = ?",
                (str(incident_id)[:80],),
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def list_incidents(
        self, limit: int = 100, offset: int = 0, status: str | None = None
    ) -> list[dict]:
        limit = max(1, min(500, int(limit)))
        offset = max(0, int(offset))
        with self._lock:
            if status is not None:
                if status not in self.STATUSES:
                    raise ValueError("Unknown incident status.")
                rows = self._conn.execute(
                    """SELECT payload_json FROM incidents
                       WHERE status = ? ORDER BY created_at DESC, id DESC
                       LIMIT ? OFFSET ?""",
                    (status, limit, offset),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """SELECT payload_json FROM incidents
                       ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",
                    (limit, offset),
                ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]

    def update_incident(
        self, incident_id: str, *, status: str | None = None,
        decision: str | None = None
    ) -> dict:
        if status is not None and status not in self.STATUSES:
            raise ValueError("Unknown incident status.")
        key = str(incident_id)[:80]
        with self._lock:
            current = self.get_incident(key)
            if current is None:
                raise KeyError("Unknown ULTRON incident.")
            if status is not None:
                current["status"] = status
            if decision is not None:
                current["decision"] = str(decision)[:120]
            updated_at = datetime.now(timezone.utc).isoformat()
            current["updated_at"] = updated_at
            with self._conn:
                self._conn.execute(
                    """UPDATE incidents
                       SET updated_at = ?, status = ?, decision = ?, payload_json = ?
                       WHERE id = ?""",
                    (
                        updated_at, current.get("status", "open"),
                        current.get("decision"), self._json(current), key,
                    ),
                )
        return current

    def add_investigation(self, incident_id: str, result: dict) -> int:
        if not isinstance(result, dict):
            raise ValueError("Investigation result must be an object.")
        key = str(incident_id)[:80]
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT payload_json, status FROM incidents WHERE id = ?", (key,)
            ).fetchone()
            if row is None:
                raise KeyError("Unknown ULTRON incident.")
            payload = json.loads(row["payload_json"])
            if row["status"] == "open":
                payload["status"] = "investigating"
                updated_at = datetime.now(timezone.utc).isoformat()
                payload["updated_at"] = updated_at
                self._conn.execute(
                    """UPDATE incidents
                       SET status = 'investigating', updated_at = ?, payload_json = ?
                       WHERE id = ?""",
                    (updated_at, self._json(payload), key),
                )
            cursor = self._conn.execute(
                """INSERT INTO investigations (incident_id, created_at, result_json)
                   VALUES (?, ?, ?)""",
                (
                    key,
                    str(result.get("timestamp") or result.get("created_at")
                        or datetime.now(timezone.utc).isoformat()),
                    self._json(result),
                ),
            )
            return int(cursor.lastrowid)

    def list_investigations(self, incident_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT result_json FROM investigations
                   WHERE incident_id = ? ORDER BY id DESC""",
                (str(incident_id)[:80],),
            ).fetchall()
        return [json.loads(row["result_json"]) for row in rows]

    def add_action(
        self, incident_id: str, action: str, status: str,
        actor: str, details: dict | None = None
    ) -> int:
        with self._lock, self._conn:
            cursor = self._conn.execute(
                """INSERT INTO response_actions
                   (incident_id, created_at, action, status, actor, details_json)
                   VALUES (?, datetime('now'), ?, ?, ?, ?)""",
                (
                    str(incident_id)[:80], str(action)[:32], str(status)[:32],
                    str(actor)[:80], self._json(details if isinstance(details, dict) else {}),
                ),
            )
            return int(cursor.lastrowid)

    def list_actions(self, incident_id: str) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT id, incident_id, created_at, action, status, actor,
                          details_json
                   FROM response_actions WHERE incident_id = ? ORDER BY id DESC""",
                (str(incident_id)[:80],),
            ).fetchall()
        return [
            {
                "id": row["id"], "incident_id": row["incident_id"],
                "timestamp": row["created_at"], "action": row["action"],
                "status": row["status"], "actor": row["actor"],
                "details": json.loads(row["details_json"]),
            }
            for row in rows
        ]

    def counts(self) -> dict:
        with self._lock:
            row = self._conn.execute(
                """SELECT COUNT(*) AS total,
                          SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_count,
                          SUM(CASE WHEN status IN ('open', 'investigating') THEN 1 ELSE 0 END) AS active
                   FROM incidents"""
            ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "open": int(row["open_count"] or 0),
            "active": int(row["active"] or 0),
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
