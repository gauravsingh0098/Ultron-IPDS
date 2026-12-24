"""Persistent, approval-gated execution for ULTRON defensive actions.

Only a temporary source-IP block through the existing IPDS ResponseEngine is
executable here. Other protection domains remain proposal-only until their
platform-specific adapters and rollback paths are independently implemented.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from threading import RLock
from typing import Callable
from .network_policy import is_public_unicast_address


class ActionApprovalService:
    ACTION = "TEMP_BLOCK"
    DEFAULT_TTL_SECONDS = 900

    def __init__(self, brain, policy, execute_temp_block: Callable,
                 is_blocked: Callable, db_path="logs/ultron_approvals.sqlite3",
                 clock=time.time, ttl_seconds=DEFAULT_TTL_SECONDS):
        if not callable(execute_temp_block) or not callable(is_blocked):
            raise ValueError("A verified response executor and block-state checker are required.")
        self.brain = brain
        self.policy = policy
        self.execute_temp_block = execute_temp_block
        self.is_blocked = is_blocked
        self.db_path = str(db_path)
        self.clock = clock
        self.ttl_seconds = max(60, min(3600, int(ttl_seconds)))
        self._lock = RLock()
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        db = sqlite3.connect(self.db_path, timeout=5)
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

    def _initialize(self):
        with self._db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_ip TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    duration_seconds INTEGER NOT NULL,
                    requested_by TEXT NOT NULL,
                    approved_by TEXT,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    completed_at REAL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_ultron_approval_status "
                       "ON approvals(status, created_at)")
            db.execute("UPDATE approvals SET status='interrupted', completed_at=? "
                       "WHERE status='executing'", (self.clock(),))
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    @staticmethod
    def _actor(value):
        actor = str(value or "").strip()[:80]
        if not actor:
            raise ValueError("An operator identity is required for approval auditing.")
        return actor

    @staticmethod
    def _duration(value):
        if isinstance(value, bool):
            raise ValueError("Temporary block duration must be an integer.")
        try:
            duration = int(value)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("Temporary block duration must be an integer.") from None
        if duration < 60 or duration > 3600:
            raise ValueError("Temporary block duration must be between 60 and 3600 seconds.")
        return duration

    def _expire(self, db):
        now = self.clock()
        db.execute(
            "UPDATE approvals SET status='expired', completed_at=? "
            "WHERE status='pending' AND expires_at<=?",
            (now, now),
        )

    def request_temp_block(self, incident_id, actor="operator",
                           duration_seconds=300, reason=None):
        actor = self._actor(actor)
        duration = self._duration(duration_seconds)
        if not self.policy.get().get("enabled"):
            raise PermissionError("Enable ULTRON before requesting a response action.")
        incident = self.brain.get_incident(str(incident_id))
        if not incident:
            raise KeyError("The requested incident does not exist.")
        target_ip = str(incident.get("source_ip", "")).strip()
        try:
            parsed_ip = ipaddress.ip_address(target_ip)
            target_ip = str(parsed_ip)
        except ValueError:
            raise PermissionError("The incident has no valid source IP to contain.") from None
        if not is_public_unicast_address(target_ip):
            raise PermissionError("Only globally routable unicast addresses can be blocked.")
        if self.policy.is_protected_ip(target_ip):
            raise PermissionError("Protected or local network addresses cannot be blocked.")
        plan = self.brain.plan_response(incident)
        if plan.get("action") != self.ACTION:
            raise PermissionError("The incident does not currently qualify for a temporary block proposal.")
        if self.is_blocked(target_ip):
            raise ValueError("The incident source is already blocked.")
        clean_reason = str(reason or incident.get("signature") or "ULTRON approved incident containment").strip()[:300]
        if not clean_reason:
            clean_reason = "ULTRON approved incident containment"
        now = self.clock()
        approval_id = str(uuid.uuid4())
        with self._lock, self._db() as db:
            self._expire(db)
            duplicate = db.execute(
                "SELECT approval_id FROM approvals WHERE incident_id=? AND status='pending'",
                (str(incident_id),),
            ).fetchone()
            if duplicate:
                raise ValueError("A pending approval already exists for this incident.")
            db.execute("""
                INSERT INTO approvals (
                    approval_id, incident_id, action, target_ip, reason,
                    duration_seconds, requested_by, status, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
            """, (approval_id, str(incident_id), self.ACTION, target_ip, clean_reason,
                  duration, actor, now, now + self.ttl_seconds))
        self.brain.record_action(
            str(incident_id), self.ACTION, "approval_requested", actor,
            {"approval_id": approval_id, "target_ip": target_ip,
             "duration_seconds": duration},
        )
        return self.get(approval_id)

    def get(self, approval_id):
        with self._lock, self._db() as db:
            self._expire(db)
            row = db.execute("SELECT * FROM approvals WHERE approval_id=?",
                             (str(approval_id),)).fetchone()
        return dict(row) if row else None

    def list_pending(self, limit=50):
        try:
            limit = max(1, min(100, int(limit)))
        except (TypeError, ValueError, OverflowError):
            limit = 50
        with self._lock, self._db() as db:
            self._expire(db)
            rows = db.execute(
                "SELECT * FROM approvals WHERE status='pending' "
                "ORDER BY created_at DESC LIMIT ?", (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def reject(self, approval_id, actor="operator", reason="Rejected by operator"):
        actor = self._actor(actor)
        now = self.clock()
        with self._lock, self._db() as db:
            self._expire(db)
            cursor = db.execute(
                "UPDATE approvals SET status='rejected', approved_by=?, "
                "reason=?, completed_at=? WHERE approval_id=? AND status='pending'",
                (actor, str(reason)[:300], now, str(approval_id)),
            )
            if cursor.rowcount != 1:
                raise ValueError("Approval is missing, expired, or no longer pending.")
            row = db.execute("SELECT * FROM approvals WHERE approval_id=?",
                             (str(approval_id),)).fetchone()
        self.brain.record_action(
            row["incident_id"], self.ACTION, "rejected", actor,
            {"approval_id": row["approval_id"], "reason": row["reason"]},
        )
        return dict(row)

    def approve(self, approval_id, actor="operator"):
        actor = self._actor(actor)
        now = self.clock()
        with self._lock, self._db() as db:
            self._expire(db)
            cursor = db.execute(
                "UPDATE approvals SET status='executing', approved_by=? "
                "WHERE approval_id=? AND status='pending' AND expires_at>?",
                (actor, str(approval_id), now),
            )
            if cursor.rowcount != 1:
                raise ValueError("Approval is missing, expired, or already processed.")
            row = db.execute("SELECT * FROM approvals WHERE approval_id=?",
                             (str(approval_id),)).fetchone()
        try:
            if not self.policy.get().get("enabled"):
                raise PermissionError("ULTRON was disabled before approval execution.")
            incident = self.brain.get_incident(row["incident_id"])
            if not incident:
                raise PermissionError("Incident source changed or is no longer available.")
            try:
                parsed_current_ip = ipaddress.ip_address(str(incident.get("source_ip", "")).strip())
                current_ip = str(parsed_current_ip)
            except ValueError:
                raise PermissionError("Incident source is no longer a valid IP address.") from None
            if current_ip != row["target_ip"]:
                raise PermissionError("Incident source changed or is no longer available.")
            if not is_public_unicast_address(current_ip):
                raise PermissionError("Only globally routable unicast addresses can be blocked.")
            if self.policy.is_protected_ip(row["target_ip"]):
                raise PermissionError("Target is protected; execution was refused.")
            plan = self.brain.plan_response(incident)
            if plan.get("action") != self.ACTION:
                raise PermissionError("Current incident policy no longer permits this action.")
            if self.is_blocked(row["target_ip"]):
                raise ValueError("Target is already blocked.")
            applied = self.execute_temp_block(
                row["target_ip"], row["reason"], row["duration_seconds"]
            )
            if not applied or not self.is_blocked(row["target_ip"]):
                raise RuntimeError("Response engine did not confirm the firewall-backed block.")
            completed = self.clock()
            with self._lock, self._db() as db:
                db.execute(
                    "UPDATE approvals SET status='executed', completed_at=? "
                    "WHERE approval_id=? AND status='executing'",
                    (completed, row["approval_id"]),
                )
            try:
                self.brain.record_action(
                    row["incident_id"], self.ACTION, "executed", actor,
                    {"approval_id": row["approval_id"], "target_ip": row["target_ip"],
                     "duration_seconds": row["duration_seconds"],
                     "verified_by_response_engine": True},
                )
            except Exception:
                # The firewall-backed action is already confirmed; never rewrite
                # an executed action as failed because a secondary audit write failed.
                pass
            return self.get(row["approval_id"])
        except Exception as exc:
            with self._lock, self._db() as db:
                db.execute(
                    "UPDATE approvals SET status='failed', completed_at=? "
                    "WHERE approval_id=? AND status='executing'",
                    (self.clock(), row["approval_id"]),
                )
            self.brain.record_action(
                row["incident_id"], self.ACTION, "execution_failed", actor,
                {"approval_id": row["approval_id"], "error": str(exc)[:240]},
            )
            raise
