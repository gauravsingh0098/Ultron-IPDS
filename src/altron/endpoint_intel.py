"""Persistent, read-only endpoint intelligence for ULTRON.

The module records bounded process lifecycle metadata, inventories network
socket metadata, and hashes only explicitly allowlisted files. It never stores
file contents, command lines, credentials, or executable paths.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import socket
import sqlite3
import stat
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from threading import RLock

from .sqlite_safety import check_schema_version, set_schema_version


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


class EndpointEventStore:
    """Bounded SQLite state for process and file-integrity observations."""

    MAX_EVENTS = 10000
    MAX_BASELINE_FILES = 20000
    MAX_INTEGRITY_SCOPES = 2000
    RETENTION_DAYS = 30
    SCHEMA_VERSION = 1

    def __init__(self, path="logs/ultron_endpoint.sqlite3"):
        if str(path) == ":memory:":
            raise ValueError("Endpoint history requires a filesystem database.")
        target = Path(path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(target)
        self._lock = RLock()
        with self._db() as db:
            check_schema_version(db, self.SCHEMA_VERSION, "endpoint store")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS endpoint_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS process_baseline (
                    pid INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    PRIMARY KEY(pid, created_at)
                );
                CREATE TABLE IF NOT EXISTS endpoint_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    observed_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_endpoint_events_time
                    ON endpoint_events(observed_at DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_endpoint_events_type
                    ON endpoint_events(event_type, observed_at DESC);
                CREATE TABLE IF NOT EXISTS integrity_baseline (
                    file_key TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS integrity_scopes (
                    scope_key TEXT PRIMARY KEY,
                    initialized_at TEXT NOT NULL
                );
            """)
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

    @staticmethod
    def _append_event(db, observed_at, event_type, subject, details):
        event_id = str(uuid.uuid4())
        db.execute(
            """INSERT INTO endpoint_events
               (event_id, observed_at, event_type, subject, details_json)
               VALUES (?, ?, ?, ?, ?)""",
            (event_id, observed_at, event_type, str(subject)[:240],
             json.dumps(details, ensure_ascii=True, sort_keys=True)[:2000]),
        )
        return {"event_id": event_id, "observed_at": observed_at,
                "event_type": event_type, "subject": str(subject)[:240],
                "details": details}

    @classmethod
    def _prune(cls, db, now):
        cutoff = (now - timedelta(days=cls.RETENTION_DAYS)).isoformat()
        db.execute("DELETE FROM endpoint_events WHERE observed_at < ?", (cutoff,))
        db.execute(
            """DELETE FROM endpoint_events WHERE id NOT IN (
                   SELECT id FROM endpoint_events ORDER BY id DESC LIMIT ?
               )""",
            (cls.MAX_EVENTS,),
        )

    def record_process_snapshot(self, snapshot, observed_at=None):
        """Persist process deltas only when both compared snapshots are complete."""
        observed_at = observed_at or _utc_now()
        if not isinstance(snapshot, dict) or not snapshot.get("available"):
            return {"state": "unavailable", "events": [], "new_processes": [],
                    "ended_processes": [], "changed_processes": []}

        processes = snapshot.get("processes")
        if not isinstance(processes, list):
            processes = []
        current = {}
        malformed = False
        for item in processes:
            if not isinstance(item, dict):
                malformed = True
                continue
            pid = _safe_int(item.get("pid"), -1)
            created_at = item.get("created_at")
            if pid <= 0 or not isinstance(created_at, str) or not created_at:
                malformed = True
                continue
            key = (pid, created_at[:64])
            current[key] = {
                "pid": pid,
                "created_at": created_at[:64],
                "name": str(item.get("name") or "unknown")[:120],
                "parent_name": str(item.get("parent_name") or "")[:120],
                "status": str(item.get("status") or "unknown")[:32],
            }

        complete = (
            not bool(snapshot.get("truncated", True))
            and _safe_int(snapshot.get("inaccessible_processes"), 0) == 0
            and not malformed
        )
        empty = {"events": [], "new_processes": [], "ended_processes": [],
                 "changed_processes": []}
        now_dt = datetime.now(timezone.utc)

        with self._lock:
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                initialized = db.execute(
                    "SELECT value FROM endpoint_meta WHERE key='process_baseline_initialized'"
                ).fetchone()
                if not complete:
                    db.commit()
                    return {"state": "incomplete", **empty,
                            "note": "Snapshot was truncated, inaccessible or malformed; no process start/exit claims were made and the previous baseline was preserved."}
                if initialized is None:
                    db.execute("DELETE FROM process_baseline")
                    db.executemany(
                        "INSERT INTO process_baseline(pid, created_at, name, status) VALUES (?, ?, ?, ?)",
                        [(v["pid"], v["created_at"], v["name"], v["status"])
                         for v in current.values()],
                    )
                    db.execute(
                        "INSERT INTO endpoint_meta(key, value) VALUES('process_baseline_initialized', '1')"
                    )
                    self._prune(db, now_dt)
                    db.commit()
                    return {"state": "baseline", **empty,
                            "note": "First complete scan established the persistent baseline; no historical changes were inferred."}

                rows = db.execute(
                    "SELECT pid, created_at, name, status FROM process_baseline"
                ).fetchall()
                previous = {
                    (int(row["pid"]), row["created_at"]): {
                        "pid": int(row["pid"]), "created_at": row["created_at"],
                        "name": row["name"], "status": row["status"],
                    } for row in rows
                }
                current_keys, previous_keys = set(current), set(previous)
                new_keys = sorted(current_keys - previous_keys)
                ended_keys = sorted(previous_keys - current_keys)
                shared = current_keys & previous_keys
                changed = [
                    {"pid": key[0], "name": current[key]["name"],
                     "previous_status": previous[key]["status"],
                     "current_status": current[key]["status"],
                     "created_at": key[1]}
                    for key in sorted(shared)
                    if current[key]["status"] != previous[key]["status"]
                ]
                events = []
                for key in new_keys:
                    item = current[key]
                    events.append(self._append_event(
                        db, observed_at, "process_started", str(item["pid"]),
                        {"pid": item["pid"], "name": item["name"],
                         "parent_name": item.get("parent_name", ""),
                         "created_at": item["created_at"]},
                    ))
                for key in ended_keys:
                    item = previous[key]
                    events.append(self._append_event(
                        db, observed_at, "process_ended", str(item["pid"]),
                        {"pid": item["pid"], "name": item["name"],
                         "created_at": item["created_at"]},
                    ))
                for item in changed:
                    events.append(self._append_event(
                        db, observed_at, "process_status_changed", str(item["pid"]), item
                    ))
                db.execute("DELETE FROM process_baseline")
                db.executemany(
                    "INSERT INTO process_baseline(pid, created_at, name, status) VALUES (?, ?, ?, ?)",
                    [(v["pid"], v["created_at"], v["name"], v["status"])
                     for v in current.values()],
                )
                self._prune(db, now_dt)
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()

        return {
            "state": "compared",
            "events": events,
            "new_processes": [current[key] for key in new_keys][:250],
            "ended_processes": [previous[key] for key in ended_keys][:250],
            "changed_processes": changed[:250],
            "note": "Persistent process deltas use PID plus process creation time. They are observations, not malware verdicts.",
        }

    def record_integrity_scan(self, observations, scopes, complete, observed_at=None):
        """Update file hashes; only complete scopes can produce deletion events."""
        observed_at = observed_at or _utc_now()
        observations = list(observations or [])
        scopes = list(scopes or [])
        events, changes = [], []
        now_dt = datetime.now(timezone.utc)
        seen = {item["file_key"] for item in observations}
        scope_keys = [("dir:" if is_directory else "file:") + prefix
                      for prefix, is_directory in scopes]

        with self._lock:
            db = self._connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                baseline_count = int(db.execute(
                    "SELECT COUNT(*) FROM integrity_baseline"
                ).fetchone()[0])
                capacity_skipped = 0
                uninitialized_scopes = set()
                for scope_key in scope_keys:
                    exists = db.execute(
                        "SELECT 1 FROM integrity_scopes WHERE scope_key=?", (scope_key,)
                    ).fetchone()
                    if exists is None:
                        uninitialized_scopes.add(scope_key)

                for item in observations:
                    key = item["file_key"]
                    old = db.execute(
                        "SELECT sha256, size_bytes, first_seen FROM integrity_baseline WHERE file_key=?",
                        (key,),
                    ).fetchone()
                    if old is None and baseline_count >= self.MAX_BASELINE_FILES:
                        capacity_skipped += 1
                        continue
                    if old is None:
                        in_new_scope = any(
                            (key.startswith(prefix) if is_directory else key == prefix)
                            for (prefix, is_directory), scope_key in zip(scopes, scope_keys)
                            if scope_key in uninitialized_scopes
                        )
                        event_type = "baseline" if in_new_scope else "file_added"
                        old_hash = None
                        first_seen = observed_at
                    elif old["sha256"] != item["sha256"] or int(old["size_bytes"]) != int(item["size_bytes"]):
                        event_type = "file_modified"
                        old_hash = old["sha256"]
                        first_seen = old["first_seen"]
                    else:
                        event_type = "unchanged"
                        old_hash = old["sha256"]
                        first_seen = old["first_seen"]

                    db.execute(
                        """INSERT INTO integrity_baseline(file_key, sha256, size_bytes, first_seen, last_seen)
                           VALUES (?, ?, ?, ?, ?)
                           ON CONFLICT(file_key) DO UPDATE SET
                             sha256=excluded.sha256, size_bytes=excluded.size_bytes,
                             last_seen=excluded.last_seen""",
                        (key, item["sha256"], int(item["size_bytes"]), first_seen, observed_at),
                    )
                    if old is None:
                        baseline_count += 1
                    if event_type not in ("unchanged", "baseline"):
                        detail = {"file_key": key, "old_sha256": old_hash,
                                  "new_sha256": item["sha256"],
                                  "size_bytes": int(item["size_bytes"])}
                        event = self._append_event(db, observed_at, event_type, key, detail)
                        events.append(event)
                        changes.append(event)

                scope_count = int(db.execute(
                    "SELECT COUNT(*) FROM integrity_scopes"
                ).fetchone()[0])
                new_scope_count = len(uninitialized_scopes)
                scope_capacity_reached = (
                    scope_count + new_scope_count > self.MAX_INTEGRITY_SCOPES
                )
                capacity_reached = capacity_skipped > 0 or scope_capacity_reached
                if complete and not capacity_reached:
                    for scope_key in scope_keys:
                        db.execute(
                            "INSERT OR IGNORE INTO integrity_scopes(scope_key, initialized_at) VALUES (?, ?)",
                            (scope_key, observed_at),
                        )
                    rows = db.execute(
                        "SELECT file_key, sha256, size_bytes FROM integrity_baseline"
                    ).fetchall()
                    for row in rows:
                        key = row["file_key"]
                        in_scope = False
                        for prefix, is_directory in scopes:
                            if (key.startswith(prefix) if is_directory else key == prefix):
                                in_scope = True
                                break
                        if in_scope and key not in seen:
                            detail = {"file_key": key, "old_sha256": row["sha256"],
                                      "new_sha256": None, "size_bytes": int(row["size_bytes"])}
                            event = self._append_event(
                                db, observed_at, "file_deleted", key, detail
                            )
                            events.append(event)
                            changes.append(event)
                            db.execute("DELETE FROM integrity_baseline WHERE file_key=?", (key,))

                self._prune(db, now_dt)
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                db.close()
        return {"events": events, "changes": changes,
                "complete": bool(complete and not capacity_reached),
                "capacity_reached": capacity_reached,
                "capacity_skipped": capacity_skipped}

    def history(self, limit=100, event_type=None):
        limit = max(1, min(500, _safe_int(limit, 100)))
        with self._lock, self._db() as db:
            if event_type:
                rows = db.execute(
                    """SELECT event_id, observed_at, event_type, subject, details_json
                       FROM endpoint_events WHERE event_type=?
                       ORDER BY id DESC LIMIT ?""",
                    (str(event_type)[:48], limit),
                ).fetchall()
            else:
                rows = db.execute(
                    """SELECT event_id, observed_at, event_type, subject, details_json
                       FROM endpoint_events ORDER BY id DESC LIMIT ?""",
                    (limit,),
                ).fetchall()
        result = []
        for row in rows:
            try:
                details = json.loads(row["details_json"])
            except (TypeError, ValueError):
                details = {}
            result.append({"event_id": row["event_id"], "observed_at": row["observed_at"],
                           "event_type": row["event_type"], "subject": row["subject"],
                           "details": details})
        return {"events": result, "count": len(result), "limit": limit,
                "retention_days": self.RETENTION_DAYS, "max_events": self.MAX_EVENTS}


class FileIntegrityMonitor:
    """Hash files only under explicit roots and only for explicitly requested paths."""

    MAX_ROOTS = 20
    MAX_DIRECTORIES = 5000
    MAX_DEPTH = 32

    @staticmethod
    def _has_symlink_component(path):
        absolute = Path(os.path.abspath(str(path)))
        current = Path(absolute.anchor)
        for part in absolute.parts[1:]:
            current = current / part
            if current.is_symlink():
                return True
        return False

    def __init__(self, store, allowed_roots=None, enabled=False):
        self.store = store
        self.enabled = bool(enabled)
        self.roots = []
        for raw in list(allowed_roots or [])[:self.MAX_ROOTS]:
            try:
                path = Path(str(raw)).expanduser()
                if self._has_symlink_component(path):
                    continue
                resolved = path.resolve(strict=True)
                if not resolved.is_dir():
                    continue
                root_id = hashlib.sha256(str(resolved).encode("utf-8")).hexdigest()[:12]
                self.roots.append((resolved, root_id))
            except (OSError, RuntimeError, ValueError):
                continue

    @classmethod
    def from_config(cls, store, path="config/ultron_integrity_roots.json"):
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("Integrity configuration must be an object.")
            roots = payload.get("allowed_roots", [])
            if not isinstance(roots, list):
                raise ValueError("allowed_roots must be a list.")
            return cls(store, roots, enabled=payload.get("enabled") is True)
        except (OSError, ValueError, TypeError):
            return cls(store, [], enabled=False)

    @staticmethod
    def _check_components(root, candidate):
        current = root
        relative = candidate.relative_to(root)
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("Symbolic links are not followed by file-integrity scans.")

    @staticmethod
    def _hash_file(path, max_file_bytes):
        before = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Only regular files can be hashed.")
        if before.st_size > max_file_bytes:
            raise ValueError("File exceeds the configured size limit.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        digest = hashlib.sha256()
        total = 0
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError("File changed type during scan.")
            if opened.st_size > max_file_bytes:
                raise ValueError("File exceeds the configured size limit.")
            with os.fdopen(fd, "rb", closefd=False) as handle:
                while True:
                    chunk = handle.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_file_bytes:
                        raise ValueError("File grew beyond the configured size limit.")
                    digest.update(chunk)
            after = os.fstat(fd)
            if (opened.st_size, opened.st_mtime_ns, opened.st_ino) != (
                after.st_size, after.st_mtime_ns, after.st_ino
            ) or total != after.st_size:
                raise ValueError("File changed while it was being hashed.")
        finally:
            os.close(fd)
        return digest.hexdigest(), total

    def scan(self, paths, max_files=500, max_file_bytes=10_000_000,
             max_total_bytes=100_000_000):
        if not isinstance(paths, (list, tuple)) or not paths:
            raise ValueError("Provide one or more relative paths under an enabled integrity root.")
        if len(paths) > 50:
            raise ValueError("At most 50 paths may be requested per scan.")
        max_files = max(1, min(1000, _safe_int(max_files, 500)))
        max_file_bytes = max(1024, min(50_000_000, _safe_int(max_file_bytes, 10_000_000)))
        max_total_bytes = max(1_000_000, min(512_000_000, _safe_int(max_total_bytes, 100_000_000)))
        if not self.enabled or not self.roots:
            return {"available": False, "enabled": False, "scanned_files": 0,
                    "changes": [], "rejected": [],
                    "reason": "File-integrity monitoring is disabled or has no valid explicitly allowlisted roots.",
                    "raw_file_contents_exposed": False}
        observations, scopes, rejected = [], [], []
        candidates = {}
        truncated = False
        for raw in paths:
            try:
                relative = PurePosixPath(str(raw).replace("\\", "/"))
                if relative.is_absolute() or (not relative.parts and str(raw).strip() not in (".", "./")) or any(
                    part in ("..", "") for part in relative.parts
                ):
                    raise ValueError("Paths must be relative and cannot contain parent traversal.")
            except ValueError as exc:
                rejected.append({"path": str(raw)[:240], "reason": str(exc)[:160]})
                continue

            found = False
            root_errors = []
            for root, root_id in self.roots:
                try:
                    candidate = root.joinpath(*relative.parts)
                    self._check_components(root, candidate)
                    resolved = candidate.resolve(strict=True)
                    resolved.relative_to(root)
                    if resolved.is_symlink():
                        raise ValueError("Symbolic links are not followed.")
                    if resolved.is_file():
                        found = True
                        scopes.append((root_id + ":" + relative.as_posix(), False))
                        candidates[(root_id, resolved)] = (root, root_id)
                    elif resolved.is_dir():
                        found = True
                        prefix = root_id + ":" + (relative.as_posix() + "/" if relative.parts else "")
                        scopes.append((prefix, True))
                        walk_errors = []
                        directories_seen = 0
                        for current, dirs, files in os.walk(
                            resolved, followlinks=False,
                            onerror=lambda error: walk_errors.append(str(error)[:160])
                        ):
                            directories_seen += 1
                            depth = len(Path(current).relative_to(resolved).parts)
                            if directories_seen > self.MAX_DIRECTORIES or (depth >= self.MAX_DEPTH and dirs):
                                truncated = True
                                break
                            linked_dirs = [name for name in dirs
                                           if (Path(current) / name).is_symlink()]
                            if linked_dirs:
                                rejected.extend({"path": str((Path(current) / name).relative_to(root)),
                                                 "reason": "symbolic link directory skipped"}
                                                for name in linked_dirs[:20])
                            dirs[:] = [name for name in dirs
                                       if not (Path(current) / name).is_symlink()]
                            for name in files:
                                item = Path(current) / name
                                if item.is_symlink():
                                    rejected.append({"path": str(item.relative_to(root)),
                                                     "reason": "symbolic link skipped"})
                                    continue
                                candidates[(root_id, item)] = (root, root_id)
                                if len(candidates) > max_files:
                                    truncated = True
                                    break
                            if truncated:
                                break
                        if walk_errors:
                            rejected.extend({"path": str(raw)[:240], "reason": err}
                                            for err in walk_errors[:20])
                    else:
                        root_errors.append("Requested path is not a regular file or directory.")
                except FileNotFoundError:
                    root_errors.append("Requested path was not found under this root.")
                except (OSError, RuntimeError, ValueError) as exc:
                    root_errors.append(str(exc)[:160])
            if not found:
                rejected.append({"path": str(raw)[:240],
                                 "reason": (root_errors[0] if root_errors else
                                            "Requested path was not found under any configured root.")})
            if truncated:
                break
        if len(candidates) > max_files:
            candidates = dict(list(candidates.items())[:max_files])
            truncated = True

        bytes_hashed = 0
        for (_root_id, path), (root, root_id) in candidates.items():
            try:
                self._check_components(root, path)
                relative = path.relative_to(root).as_posix()
                current_size = path.stat(follow_symlinks=False).st_size
                if current_size > max_file_bytes:
                    raise ValueError("File exceeds the configured per-file size limit.")
                remaining = max_total_bytes - bytes_hashed
                if current_size > remaining:
                    truncated = True
                    rejected.append({"path": relative[:240],
                                     "reason": "Total scan byte budget reached."})
                    break
                digest, size = self._hash_file(path, min(max_file_bytes, remaining))
                bytes_hashed += size
                observations.append({
                    "file_key": root_id + ":" + relative,
                    "sha256": digest,
                    "size_bytes": size,
                })
            except (OSError, RuntimeError, ValueError) as exc:
                rejected.append({"path": str(path.relative_to(root))[:240],
                                 "reason": str(exc)[:160]})

        complete = not truncated and not rejected
        stored = self.store.record_integrity_scan(observations, scopes, complete)
        return {
            "available": True,
            "enabled": True,
            "scanned_files": max(0, len(observations) - stored["capacity_skipped"]),
            "truncated": truncated,
            "complete": stored["complete"],
            "baseline_capacity_reached": stored["capacity_reached"],
            "changes": stored["changes"],
            "rejected": rejected[:100],
            "bytes_hashed": bytes_hashed,
            "limits": {"max_files": max_files, "max_file_bytes": max_file_bytes,
                       "max_total_bytes": max_total_bytes,
                       "max_directories": self.MAX_DIRECTORIES,
                       "max_depth": self.MAX_DEPTH},
            "coverage": "Only explicitly requested paths beneath configured roots were examined.",
            "raw_file_contents_exposed": False,
            "raw_file_contents_persisted": False,
            "note": "A first scan establishes a hash baseline. Hash changes are integrity signals, not proof of malicious activity.",
        }


class EndpointIntelligence:
    """Coordinates process history, socket metadata and file-integrity scans."""

    def __init__(self, host_collector, store, integrity_monitor=None):
        self.host_collector = host_collector
        self.store = store
        self.integrity_monitor = integrity_monitor or FileIntegrityMonitor(store)

    def scan_processes(self, limit=250):
        snapshot = self.host_collector.collect_snapshot(limit=limit)
        result = self.store.record_process_snapshot(snapshot)
        return {
            "platform": snapshot.get("platform", platform.system().lower()),
            "snapshot": {key: snapshot.get(key) for key in (
                "available", "collected_at", "total_processes", "returned_processes",
                "truncated", "inaccessible_processes", "memory"
            )},
            "process_history": result,
            "process_observations": [
                {
                    "event_id": "process-" + hashlib.sha256(
                        (str(item.get("pid")) + ":" + str(item.get("created_at"))).encode("utf-8")
                    ).hexdigest()[:24],
                    "process_name": str(item.get("name") or "unknown")[:120],
                    "parent_process": str(item.get("parent_name") or "")[:120],
                    "status": str(item.get("status") or "unknown")[:32],
                    "observed_at": str(snapshot.get("collected_at") or _utc_now())[:64],
                    "created_at": str(item.get("created_at") or "")[:64],
                }
                for item in (snapshot.get("processes") or [])[:250]
                if isinstance(item, dict) and item.get("pid") and item.get("created_at")
            ],
            "analysis_only": True,
            "privacy": "No command lines, usernames, environment variables, executable paths or file contents are collected.",
        }

    def network_snapshot(self, limit=250):
        limit = max(1, min(1000, _safe_int(limit, 250)))
        try:
            import psutil
        except ImportError:
            return {"available": False, "reason": "psutil is not installed.",
                    "connections": [], "analysis_only": True}
        try:
            raw = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError, NotImplementedError) as exc:
            return {"available": False, "reason": str(exc)[:160],
                    "connections": [], "analysis_only": True}
        connections = []
        for item in raw:
            local = getattr(item, "laddr", None)
            remote = getattr(item, "raddr", None)
            local_ip = getattr(local, "ip", None) if local else None
            remote_ip = getattr(remote, "ip", None) if remote else None
            if local_ip:
                try:
                    local_ip = str(ipaddress.ip_address(local_ip))
                except ValueError:
                    continue
            if remote_ip:
                try:
                    remote_ip = str(ipaddress.ip_address(remote_ip))
                except ValueError:
                    continue
            connections.append({
                "family": "ipv6" if getattr(item, "family", None) == socket.AF_INET6 else "ipv4",
                "type": "tcp" if getattr(item, "type", None) == socket.SOCK_STREAM else "udp",
                "local_address": local_ip,
                "local_port": _safe_int(getattr(local, "port", 0)) if local else None,
                "remote_address": remote_ip,
                "remote_port": _safe_int(getattr(remote, "port", 0)) if remote else None,
                "status": str(getattr(item, "status", "unknown") or "unknown")[:24],
                "pid": _safe_int(getattr(item, "pid", 0), 0) or None,
            })
        connections.sort(key=lambda row: (
            row["status"], row["remote_address"] or "", row["remote_port"] or 0,
            row["pid"] or 0
        ))
        return {
            "available": True,
            "collected_at": _utc_now(),
            "total_connections": len(connections),
            "connections": connections[:limit],
            "truncated": len(connections) > limit,
            "analysis_only": True,
            "limitations": [
                "Socket visibility depends on operating-system permissions.",
                "A connection is not evidence of malicious activity by itself.",
                "No packet payloads, DNS history, process command lines or user identities are collected.",
            ],
        }

    def scan_files(self, paths, max_files=500, max_file_bytes=10_000_000,
                   max_total_bytes=100_000_000):
        return self.integrity_monitor.scan(paths, max_files, max_file_bytes, max_total_bytes)

    def history(self, limit=100, event_type=None):
        return self.store.history(limit, event_type)
