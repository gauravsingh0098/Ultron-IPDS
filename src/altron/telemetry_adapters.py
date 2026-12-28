"""Read-only, bounded adapters connecting existing host telemetry to ULTRON.

No process execution, packet payload collection, raw log persistence, file-content
ingestion or response actions are performed. Collection is operator-triggered or explicitly started as bounded polling.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import platform
import re
import shlex
import stat
import uuid
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path


class LinuxAuthLogAdapter:
    """Incremental parser for standard Linux authentication logs."""

    DEFAULT_PATHS = ("/var/log/auth.log", "/var/log/secure")
    MAX_READ_BYTES = 262144
    MAX_LINES = 500
    MAX_EVENT_AGE_SECONDS = 900
    FAILED = re.compile(
        r"^([A-Z][a-z]{2} +[0-9]{1,2} +[0-9]{2}:[0-9]{2}:[0-9]{2}).*Failed password for (?:invalid user )?([^ ]+) from ([0-9a-fA-F:.]+) port [0-9]+"
    )
    ACCEPTED = re.compile(
        r"^([A-Z][a-z]{2} +[0-9]{1,2} +[0-9]{2}:[0-9]{2}:[0-9]{2}).*Accepted (?:password|publickey|keyboard-interactive/pam) for ([^ ]+) from ([0-9a-fA-F:.]+) port [0-9]+"
    )

    def __init__(self, paths=None):
        self.paths = tuple(str(item) for item in (paths or self.DEFAULT_PATHS))
        self._cursors = {}

    @staticmethod
    def _observed_at(value):
        try:
            current = datetime.now().astimezone()
            parsed = datetime.strptime(value, "%b %d %H:%M:%S")
            parsed = parsed.replace(year=current.year, tzinfo=current.tzinfo)
            if parsed > current + timedelta(days=1):
                parsed = parsed.replace(year=current.year - 1)
            return parsed.astimezone(timezone.utc).isoformat()
        except (TypeError, ValueError, OverflowError):
            return None

    def collect(self, host_id=None):
        if platform.system().lower() != "linux":
            return {"available": False, "events": [], "lines_read": 0,
                    "reason": "Linux authentication log adapter is not applicable on this platform."}
        selected = None
        for raw_path in self.paths[:4]:
            path = Path(raw_path)
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                selected = path
                break
            except OSError:
                continue
        if selected is None:
            return {"available": False, "events": [], "lines_read": 0,
                    "reason": "No readable standard Linux authentication log was found."}
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(selected), flags)
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    return {"available": False, "events": [], "lines_read": 0,
                            "reason": "Authentication source is not a regular file."}
                key = str(selected)
                cursor = self._cursors.get(key)
                incremental = bool(cursor and cursor[0] == info.st_ino and cursor[1] <= info.st_size)
                if incremental:
                    start = cursor[1]
                else:
                    start = max(0, info.st_size - self.MAX_READ_BYTES)
                handle.seek(start)
                data = handle.read(self.MAX_READ_BYTES)
                newline = data.rfind(bytes([10]))
                if newline < 0:
                    self._cursors[key] = (info.st_ino, start)
                    return {"available": True, "events": [], "lines_read": 0,
                            "truncated": info.st_size - start > self.MAX_READ_BYTES,
                            "reason": "No complete authentication log lines were available."}
                complete = data[:newline + 1]
                consumed = newline + 1
                if start and not incremental:
                    first_newline = complete.find(bytes([10]))
                    complete = complete[first_newline + 1:] if first_newline >= 0 else b""
                self._cursors[key] = (info.st_ino, start + consumed)
        except (OSError, ValueError):
            return {"available": False, "events": [], "lines_read": 0,
                    "reason": "Authentication log could not be read safely."}

        lines = complete.splitlines()[-self.MAX_LINES:]
        events = []
        skipped_stale = 0
        current_utc = datetime.now(timezone.utc)
        host_identity = str(host_id or platform.node()).casefold()
        pseudonymous_host = "host-" + hashlib.sha256(
            host_identity.encode("utf-8", "replace")
        ).hexdigest()[:16]
        for index, raw_line in enumerate(lines):
            line = raw_line.decode("utf-8", errors="replace").strip()
            match = self.FAILED.search(line)
            outcome = "failure"
            if match is None:
                match = self.ACCEPTED.search(line)
                outcome = "success"
            if match is None:
                continue
            stamp, identity, address = match.groups()
            observed_at = self._observed_at(stamp)
            if not observed_at:
                skipped_stale += 1
                continue
            observed_dt = datetime.fromisoformat(observed_at)
            age_seconds = (current_utc - observed_dt).total_seconds()
            if age_seconds > self.MAX_EVENT_AGE_SECONDS or age_seconds < -60:
                skipped_stale += 1
                continue
            fingerprint = hashlib.sha256(str(info.st_ino).encode("ascii") + b":" + str(start).encode("ascii") + b":" + str(index).encode("ascii") + b":" + raw_line).hexdigest()
            events.append({
                "event_id": "authlog-" + fingerprint[:24],
                "event_type": "authentication",
                "observed_at": observed_at,
                "host_id": pseudonymous_host,
                "source": "linux_auth_log",
                "source_type": "identity",
                "parse_quality": 85,
                "identity_ref": "identity-" + hashlib.sha256(identity.casefold().encode("utf-8", "replace")).hexdigest()[:16],
                "source_ip": address[:64],
                "outcome": outcome,
                "remote": True,
                "action": "remote_logon" if outcome == "success" else "login",
            })
        return {
            "available": True, "events": events, "lines_read": len(lines),
            "events_parsed": len(events),
            "events_skipped_outside_window": skipped_stale,
            "truncated": len(data) >= self.MAX_READ_BYTES,
            "source": "linux_auth_log",
        }


class LinuxAuditLogAdapter:
    """Incremental, read-only parser for Linux auditd syscall/path records.

    Only process starts and bounded file-operation metadata are emitted. User
    names, command arguments, file paths, inode values and raw audit records
    are never retained.
    """

    DEFAULT_PATHS = ("/var/log/audit/audit.log",)
    MAX_READ_BYTES = 262144
    MAX_LINES = 1000
    MAX_EVENTS = 500
    MAX_PENDING_GROUPS = 128
    MAX_PENDING_AGE_SECONDS = 5
    MAX_EVENT_AGE_SECONDS = 900
    HEADER = re.compile(
        r"^type=([A-Z_]+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$"
    )
    EXEC_SYSCALLS = {
        "c000003e": {59, 322},
        "40000003": {11, 358},
        "c00000b7": {221, 281},
    }
    RENAME_SYSCALLS = {38, 82, 264, 276, 316}
    WRITE_SYSCALLS = {1, 18, 20, 64, 66, 68, 286, 287, 296, 328}
    DELETE_SYSCALLS = {35, 39, 84, 87, 263}
    CREATE_SYSCALLS = {34, 83, 85, 258}

    def __init__(self, paths=None, clock=None):
        self.paths = tuple(str(item) for item in (paths or self.DEFAULT_PATHS))
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._cursors = {}
        self._pending = {}
        self._lock = threading.RLock()

    @classmethod
    def _parse_record(cls, line):
        match = cls.HEADER.match(line)
        if not match:
            return None
        record_type, epoch, serial, payload = match.groups()
        if len(epoch) > 24 or len(serial) > 20 or len(payload) > 8192 or len(line) > 8192:
            return None
        try:
            tokens = shlex.split(payload, posix=True)
        except ValueError:
            return None
        fields = {}
        for token in tokens:
            if "=" in token:
                key, value = token.split("=", 1)
                fields[key] = value
        try:
            observed = datetime.fromtimestamp(float(epoch), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return record_type, int(serial), observed, fields

    @staticmethod
    def _host(host_id):
        identity = str(host_id or platform.node() or "unknown").casefold()[:256]
        return "host-" + hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:16]

    @staticmethod
    def _basename(value):
        return str(value or "").replace("\\", "/").rsplit("/", 1)[-1][:100]

    def _flush_group(self, group, host_id, inode, now):
        syscall = group.get("syscall")
        if not isinstance(syscall, dict) or str(syscall.get("success", "")).lower() != "yes":
            return []
        observed = group.get("observed_at")
        if not isinstance(observed, datetime):
            return []
        age = (now - observed).total_seconds()
        if age > self.MAX_EVENT_AGE_SECONDS or age < -60:
            return []
        serial = int(group.get("serial", 0))
        syscall_number = -1
        try:
            syscall_number = int(str(syscall.get("syscall", "-1")), 0)
        except (TypeError, ValueError, OverflowError):
            pass
        arch = str(syscall.get("arch", "")).lower()
        fingerprint_base = f"{inode}:{serial}:{observed.isoformat()}"
        events = []
        if syscall_number in self.EXEC_SYSCALLS.get(arch, set()):
            process_name = self._basename(syscall.get("exe") or syscall.get("comm"))
            if process_name:
                fingerprint = hashlib.sha256(
                    (fingerprint_base + ":process").encode("utf-8")
                ).hexdigest()
                events.append({
                    "event_id": "audit-" + fingerprint[:24],
                    "event_type": "process",
                    "observed_at": observed.isoformat(),
                    "host_id": host_id,
                    "source": "linux_endpoint",
                    "source_type": "endpoint",
                    "parse_quality": 90,
                    "process_name": process_name,
                    "parent_process": "",
                    "action": "process_start",
                })

        paths = group.get("paths", [])[:10]
        if paths:
            name_types = {str(item.get("nametype", "")).upper() for item in paths}
            if syscall_number in self.RENAME_SYSCALLS:
                operation = "rename"
            elif "DELETE" in name_types or syscall_number in self.DELETE_SYSCALLS:
                operation = "delete"
            elif "CREATE" in name_types or syscall_number in self.CREATE_SYSCALLS:
                operation = "create"
            elif syscall_number in self.WRITE_SYSCALLS:
                operation = "write"
            else:
                operation = ""
            if operation:
                fingerprint = hashlib.sha256(
                    (fingerprint_base + ":file:" + operation).encode("utf-8")
                ).hexdigest()
                events.append({
                    "event_id": "audit-" + fingerprint[:24],
                    "event_type": "file",
                    "observed_at": observed.isoformat(),
                    "host_id": host_id,
                    "source": "file_integrity",
                    "source_type": "file_integrity",
                    "parse_quality": 90,
                    "operation": operation,
                    "file_count": max(1, len(paths)),
                })
        return events

    def collect(self, host_id=None):
        if platform.system().lower() != "linux":
            return {
                "available": False, "events": [], "records_read": 0,
                "reason": "Linux audit log adapter is not applicable on this platform.",
            }
        with self._lock:
            selected = None
            for raw_path in self.paths[:4]:
                path = Path(raw_path)
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    selected = path
                    break
                except OSError:
                    continue
            if selected is None:
                return {
                    "available": False, "events": [], "records_read": 0,
                    "reason": "No readable auditd log file was found.",
                }
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(str(selected), flags)
                with os.fdopen(fd, "rb") as handle:
                    info = os.fstat(handle.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        return {
                            "available": False, "events": [], "records_read": 0,
                            "reason": "Audit source is not a regular file.",
                        }
                    key = str(selected)
                    cursor = self._cursors.get(key)
                    if cursor and cursor[0] != info.st_ino:
                        self._pending.clear()
                    incremental = bool(cursor and cursor[0] == info.st_ino and cursor[1] <= info.st_size)
                    start = cursor[1] if incremental else max(0, info.st_size - self.MAX_READ_BYTES)
                    handle.seek(start)
                    data = handle.read(self.MAX_READ_BYTES)
                    newline = data.rfind(b"\n")
                    if newline < 0:
                        self._cursors[key] = (info.st_ino, start)
                        now = self.clock()
                        if now.tzinfo is None:
                            now = now.replace(tzinfo=timezone.utc)
                        now = now.astimezone(timezone.utc)
                        host_ref = self._host(host_id)
                        expired_events = []
                        for old_serial, old_group in list(self._pending.items()):
                            pending_time = old_group.get("observed_at")
                            if isinstance(pending_time, datetime) and (
                                now - pending_time
                            ).total_seconds() > self.MAX_PENDING_AGE_SECONDS:
                                self._pending.pop(old_serial, None)
                                expired_events.extend(
                                    self._flush_group(old_group, host_ref, info.st_ino, now)
                                )
                        return {
                            "available": True, "events": expired_events,
                            "records_read": 0, "events_parsed": len(expired_events),
                            "pending_groups": len(self._pending),
                            "truncated": len(data) >= self.MAX_READ_BYTES,
                            "reason": "No complete audit records were available.",
                            "source": "linux_audit_log", "raw_records_retained": False,
                        }
                    complete = data[:newline + 1]
                    consumed = newline + 1
                    if start and not incremental:
                        first_newline = complete.find(b"\n")
                        complete = complete[first_newline + 1:] if first_newline >= 0 else b""
                    self._cursors[key] = (info.st_ino, start + consumed)
            except (OSError, ValueError):
                return {
                    "available": False, "events": [], "records_read": 0,
                    "reason": "Audit log could not be read safely.",
                }

            now = self.clock()
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
            now = now.astimezone(timezone.utc)
            pseudonymous_host = self._host(host_id)
            lines = complete.splitlines()
            truncated = len(data) >= self.MAX_READ_BYTES or len(lines) > self.MAX_LINES
            lines = lines[-self.MAX_LINES:]
            events = []
            skipped = 0
            for raw_line in lines:
                if len(raw_line) > 8192:
                    skipped += 1
                    continue
                line = raw_line.decode("utf-8", errors="replace").strip()
                parsed = self._parse_record(line)
                if parsed is None:
                    skipped += 1
                    continue
                record_type, serial, observed, fields = parsed
                if record_type == "SYSCALL":
                    for old_serial, old_group in list(self._pending.items()):
                        if old_serial != serial:
                            events.extend(self._flush_group(old_group, pseudonymous_host, info.st_ino, now))
                            self._pending.pop(old_serial, None)
                    group = self._pending.setdefault(
                        serial, {"serial": serial, "observed_at": observed, "paths": []}
                    )
                    group["syscall"] = fields
                    group["observed_at"] = observed
                elif record_type == "PATH":
                    group = self._pending.get(serial)
                    if group is not None:
                        group["paths"].append({
                            "nametype": str(fields.get("nametype", ""))[:16],
                        })
                elif record_type == "EOE":
                    group = self._pending.pop(serial, None)
                    if group is not None:
                        events.extend(self._flush_group(group, pseudonymous_host, info.st_ino, now))
                if len(self._pending) > self.MAX_PENDING_GROUPS:
                    oldest_serial = next(iter(self._pending))
                    oldest = self._pending.pop(oldest_serial)
                    events.extend(self._flush_group(oldest, pseudonymous_host, info.st_ino, now))
                if len(events) >= self.MAX_EVENTS:
                    truncated = True
                    events = events[:self.MAX_EVENTS]
                    break
            for old_serial, old_group in list(self._pending.items()):
                pending_time = old_group.get("observed_at")
                if isinstance(pending_time, datetime) and (
                    now - pending_time
                ).total_seconds() > self.MAX_PENDING_AGE_SECONDS:
                    self._pending.pop(old_serial, None)
                    events.extend(self._flush_group(old_group, pseudonymous_host, info.st_ino, now))
            if len(events) > self.MAX_EVENTS:
                truncated = True
                events = events[:self.MAX_EVENTS]
            return {
                "available": True,
                "events": events,
                "records_read": len(lines),
                "events_parsed": len(events),
                "records_skipped": skipped,
                "pending_groups": len(self._pending),
                "truncated": truncated,
                "source": "linux_audit_log",
                "raw_records_retained": False,
            }


class WindowsSecurityEventLogAdapter:
    """Bounded, read-only parser for Windows logon, process and service events.

    Uses the built-in Windows Event Log API through optional pywin32. Security
    event IDs 4624/4625/4688 and System event ID 7045 are normalized; identity
    fields are pseudonymized and raw records, command lines, service paths and
    account names are never retained.
    """

    MAX_RECORDS = 500
    MAX_EVENT_AGE_SECONDS = 900
    SUCCESS_EVENT_ID = 4624
    FAILURE_EVENT_ID = 4625

    def __init__(self, event_reader=None, clock=None):
        self.event_reader = event_reader or self._read_windows_events
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    @classmethod
    def _read_windows_events(cls):
        if platform.system().lower() != "windows":
            raise OSError("Windows Event Log is available only on Windows.")
        try:
            import win32evtlog
        except ImportError as exc:
            raise OSError("Optional pywin32 package is not installed.") from exc

        records = []
        channels = {}
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

        def read_channel(channel, limit, required):
            handle = None
            try:
                handle = win32evtlog.OpenEventLog(None, channel)
                collected = []
                while len(collected) < limit:
                    batch = win32evtlog.ReadEventLog(handle, flags, 0)
                    if not batch:
                        break
                    remaining = limit - len(collected)
                    collected.extend(batch[:remaining])
                    if len(batch) >= remaining:
                        break
                channels[channel] = "available"
                return collected
            except Exception:
                channels[channel] = "unavailable_or_denied"
                if required:
                    raise
                return []
            finally:
                if handle is not None:
                    win32evtlog.CloseEventLog(handle)

        # Reserve bounded capacity for less frequent System service-install
        # events without allowing either channel to exceed the global limit.
        records.extend(read_channel("Security", cls.MAX_RECORDS - 50, required=True))
        if len(records) < cls.MAX_RECORDS:
            read_channel_limit = cls.MAX_RECORDS - len(records)
            records.extend(read_channel("System", read_channel_limit, required=False))
        return {"records": records[:cls.MAX_RECORDS], "channels": channels}

    @staticmethod
    def _timestamp(value):
        try:
            if hasattr(value, "isoformat"):
                parsed = value
            else:
                parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.astimezone()
            return parsed.astimezone(timezone.utc)
        except (TypeError, ValueError, OverflowError, OSError):
            return None

    @staticmethod
    def _field(inserts, index):
        try:
            value = inserts[index]
        except (IndexError, TypeError):
            return ""
        return str(value or "").strip()[:256]

    def collect(self, host_id=None):
        if platform.system().lower() != "windows":
            return {
                "available": False, "events": [], "records_read": 0,
                "reason": "Windows Security Event Log adapter is not applicable on this platform.",
            }
        try:
            reader_result = self.event_reader()
            if isinstance(reader_result, dict) and isinstance(reader_result.get("records"), list):
                records = reader_result["records"]
                channels = reader_result.get("channels", {})
                if not isinstance(channels, dict):
                    channels = {}
            else:
                records = reader_result
                channels = {}
        except Exception as exc:
            return {
                "available": False, "events": [], "records_read": 0,
                "channels": {"Security": "unavailable_or_denied", "System": "not_attempted"},
                "reason": "Windows Event Log could not be read: " + type(exc).__name__,
            }

        now = self.clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        now = now.astimezone(timezone.utc)
        host_identity = str(host_id or platform.node()).casefold()
        pseudonymous_host = "host-" + hashlib.sha256(
            host_identity.encode("utf-8", "replace")
        ).hexdigest()[:16]
        events = []
        skipped = 0

        for record in list(records or [])[:self.MAX_RECORDS]:
            try:
                event_id = int(record.EventID) & 0xFFFF
                inserts = getattr(record, "StringInserts", None) or ()
                if event_id == 7045:
                    observed = self._timestamp(getattr(record, "TimeGenerated", None))
                    if observed is None:
                        skipped += 1
                        continue
                    age = (now - observed).total_seconds()
                    if age > self.MAX_EVENT_AGE_SECONDS or age < -60:
                        skipped += 1
                        continue
                    # System event 7045 contains service name, binary path and
                    # service account. Do not retain any of those values.
                    inserts = getattr(record, "StringInserts", None) or ()
                    if len(inserts) < 2 or not self._field(inserts, 1):
                        skipped += 1
                        continue
                    record_number = str(getattr(record, "RecordNumber", "") or "")
                    fingerprint = hashlib.sha256(
                        (record_number + ":7045:" + observed.isoformat()).encode("utf-8")
                    ).hexdigest()
                    events.append({
                        "event_id": "winevent-service-" + fingerprint[:24],
                        "event_type": "process",
                        "observed_at": observed.isoformat(),
                        "host_id": pseudonymous_host,
                        "source": "windows_system_log",
                        "source_type": "endpoint",
                        "parse_quality": 90,
                        "process_name": "service",
                        "parent_process": "",
                        "action": "service_created",
                    })
                    continue
                if event_id == 4688:
                    observed = self._timestamp(getattr(record, "TimeGenerated", None))
                    if observed is None:
                        skipped += 1
                        continue
                    age = (now - observed).total_seconds()
                    if age > self.MAX_EVENT_AGE_SECONDS or age < -60 or len(inserts) < 14:
                        skipped += 1
                        continue
                    process_path = self._field(inserts, 5).replace("/", "\\\\")
                    parent_path = self._field(inserts, 13).replace("/", "\\\\")
                    process_name = process_path.rsplit("\\\\", 1)[-1]
                    parent_process = parent_path.rsplit("\\\\", 1)[-1]
                    if not process_name or process_name in {"-", "unknown"}:
                        skipped += 1
                        continue
                    record_number = str(getattr(record, "RecordNumber", "") or "")
                    fingerprint = hashlib.sha256(
                        (record_number + ":4688:" + observed.isoformat() + ":" + process_name).encode("utf-8")
                    ).hexdigest()
                    events.append({
                        "event_id": "winevent-proc-" + fingerprint[:24],
                        "event_type": "process",
                        "observed_at": observed.isoformat(),
                        "host_id": pseudonymous_host,
                        "source": "windows_security_log",
                        "source_type": "endpoint",
                        "parse_quality": 90,
                        "process_name": process_name,
                        "parent_process": "" if parent_process in {"", "-"} else parent_process,
                        "action": "process_start",
                    })
                    continue
                if event_id not in {self.SUCCESS_EVENT_ID, self.FAILURE_EVENT_ID}:
                    continue
                # Event 4624 and 4625 share the target account and logon type
                # positions, while the source address is at index 18/19.
                username = self._field(inserts, 5)
                domain = self._field(inserts, 6)
                logon_index = 8 if event_id == self.SUCCESS_EVENT_ID else 10
                address_index = 18 if event_id == self.SUCCESS_EVENT_ID else 19
                logon_type = self._field(inserts, logon_index)
                address = self._field(inserts, address_index)
                if not username or username in {"-", "ANONYMOUS LOGON"}:
                    skipped += 1
                    continue

                observed = self._timestamp(getattr(record, "TimeGenerated", None))
                if observed is None:
                    skipped += 1
                    continue
                age = (now - observed).total_seconds()
                if age > self.MAX_EVENT_AGE_SECONDS or age < -60:
                    skipped += 1
                    continue

                source_ip = None
                if address and address not in {"-", "127.0.0.1", "::1"}:
                    try:
                        source_ip = str(ipaddress.ip_address(address))
                    except ValueError:
                        source_ip = None

                try:
                    logon_type_number = int(logon_type)
                except (TypeError, ValueError):
                    logon_type_number = 0
                remote = logon_type_number in {3, 10}
                outcome = "success" if event_id == self.SUCCESS_EVENT_ID else "failure"
                record_number = str(getattr(record, "RecordNumber", "") or "")
                identity_value = (domain + "\\" + username).casefold()
                fingerprint = hashlib.sha256(
                    (record_number + ":" + str(event_id) + ":" + observed.isoformat()).encode("utf-8")
                ).hexdigest()
                events.append({
                    "event_id": "winevent-" + fingerprint[:24],
                    "event_type": "authentication",
                    "observed_at": observed.isoformat(),
                    "host_id": pseudonymous_host,
                    "source": "windows_security_log",
                    "source_type": "identity",
                    "parse_quality": 90,
                    "identity_ref": "identity-" + hashlib.sha256(
                        identity_value.encode("utf-8", "replace")
                    ).hexdigest()[:16],
                    "source_ip": source_ip,
                    "outcome": outcome,
                    "remote": remote,
                    "action": "remote_logon" if remote else "login",
                })
            except (AttributeError, TypeError, ValueError, OverflowError):
                skipped += 1

        return {
            "available": True,
            "events": events,
            "records_read": min(len(records or []), self.MAX_RECORDS),
            "events_parsed": len(events),
            "events_skipped": skipped,
            "source": "windows_security_log",
            "channels": channels or {"Security": "unknown", "System": "unknown"},
        }


class EndpointTelemetryAdapter:
    MAX_PROCESS_EVENTS = 250
    MAX_SOCKET_EVENTS = 250

    def __init__(self, endpoint_intel, brain, host_name=None, platform_name=None,
                 auth_log=None, windows_auth_log=None, audit_log=None):
        self.endpoint_intel = endpoint_intel
        self.brain = brain
        self.host_name = host_name or platform.node
        self.platform_name = platform_name or platform.system
        self.auth_log = auth_log or LinuxAuthLogAdapter()
        self.windows_auth_log = windows_auth_log or WindowsSecurityEventLogAdapter()
        self.audit_log = audit_log or LinuxAuditLogAdapter()
        self._collect_lock = threading.RLock()

    def analyze_ipds_alert(self, packet, alert):
        """Forward one existing IPDS alert's network metadata into shared detections."""
        if not isinstance(packet, dict) or not isinstance(alert, dict):
            raise ValueError("IPDS packet and alert metadata must be objects.")
        event = {
            "event_id": "ipds-" + uuid.uuid4().hex,
            "event_type": "network",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "host_id": self.host_name(),
            "source": "ipds_network",
            "source_type": "network",
            "parse_quality": 95,
            "source_ip": packet.get("src"),
            "destination_ip": packet.get("dst"),
            "destination_port": packet.get("dport"),
            "protocol": packet.get("proto", "unknown"),
        }
        return self.brain.analyze_telemetry_event(event)

    def status(self) -> dict:
        platform_id = str(self.platform_name()).lower()[:24]
        return {
            "available": True,
            "mode": "operator_triggered_read_only",
            "platform": platform_id,
            "process_limit": self.MAX_PROCESS_EVENTS,
            "socket_limit": self.MAX_SOCKET_EVENTS,
            "process_names_only": True,
            "socket_metadata_only": True,
            "authentication_mode": (
                "read_only_linux_auth_log_if_available" if platform_id == "linux" else
                "read_only_windows_security_and_system_event_logs_if_available" if platform_id == "windows" else
                "provider_feed_required"
            ),
            "audit_mode": "read_only_linux_auditd_log_if_available" if platform_id == "linux" else "not_applicable",
            "response_authority": False,
        }

    def _collect_once(self) -> dict:
        platform_id = str(self.platform_name()).lower()
        source = ("windows_endpoint" if platform_id == "windows" else
                  "linux_endpoint" if platform_id == "linux" else "unknown")
        host_id = str(self.host_name() or "unknown")[:128]
        try:
            process_scan = self.endpoint_intel.scan_processes(self.MAX_PROCESS_EVENTS)
            if not isinstance(process_scan, dict):
                raise TypeError("process collector returned an invalid result")
        except Exception as exc:
            process_scan = {
                "snapshot": {"available": False, "reason": "collector_error"},
                "process_history": {"state": "unavailable"},
                "process_observations": [],
            }
            errors = [{"source": "process", "reason": type(exc).__name__}]
        else:
            errors = []
        process_events = 0
        findings = []
        linked_incidents = []

        if process_scan.get("snapshot", {}).get("available"):
            for item in process_scan.get("process_observations", [])[:self.MAX_PROCESS_EVENTS]:
                event = {
                    "event_id": item["event_id"],
                    "event_type": "process",
                    "observed_at": item.get("observed_at") or item.get("created_at"),
                    "host_id": host_id,
                    "source": source,
                    "source_type": "endpoint",
                    "parse_quality": 90,
                    "process_name": item.get("process_name"),
                    "parent_process": item.get("parent_process"),
                    "action": "process_observed",
                }
                try:
                    result = self.brain.analyze_telemetry_event(event)
                    process_events += int(bool(result.get("accepted")))
                    findings.extend(result.get("findings", []))
                    linked_incidents.extend(result.get("linked_incidents", []))
                except (ValueError, TypeError, KeyError) as exc:
                    errors.append({"source": "process_event", "reason": type(exc).__name__})

        if platform_id == "linux":
            auth_scan = self.auth_log.collect(host_id=host_id)
        elif platform_id == "windows":
            auth_scan = self.windows_auth_log.collect(host_id=host_id)
        else:
            auth_scan = {
                "available": False, "events": [], "records_read": 0,
                "reason": "No native authentication log adapter is configured for this platform.",
            }
        auth_events = 0
        auth_process_events = 0
        for event in auth_scan.get("events", [])[:self.MAX_PROCESS_EVENTS]:
            try:
                result = self.brain.analyze_telemetry_event(event)
                if event.get("event_type") == "process":
                    auth_process_events += int(bool(result.get("accepted")))
                else:
                    auth_events += int(bool(result.get("accepted")))
                findings.extend(result.get("findings", []))
                linked_incidents.extend(result.get("linked_incidents", []))
            except (ValueError, TypeError, KeyError) as exc:
                errors.append({"source": "authentication", "reason": type(exc).__name__})

        if platform_id == "linux":
            audit_scan = self.audit_log.collect(host_id=host_id)
        else:
            audit_scan = {
                "available": False, "events": [], "records_read": 0,
                "reason": "Linux auditd source is not applicable on this platform.",
            }
        audit_process_events = 0
        audit_file_events = 0
        for event in audit_scan.get("events", [])[:500]:
            try:
                result = self.brain.analyze_telemetry_event(event)
                if event.get("event_type") == "process":
                    audit_process_events += int(bool(result.get("accepted")))
                elif event.get("event_type") == "file":
                    audit_file_events += int(bool(result.get("accepted")))
                findings.extend(result.get("findings", []))
                linked_incidents.extend(result.get("linked_incidents", []))
            except (ValueError, TypeError, KeyError) as exc:
                errors.append({"source": "linux_audit_log", "reason": type(exc).__name__})

        try:
            network_scan = self.endpoint_intel.network_snapshot(self.MAX_SOCKET_EVENTS)
            if not isinstance(network_scan, dict):
                raise TypeError("network collector returned an invalid result")
        except Exception as exc:
            network_scan = {
                "available": False, "connections": [], "total_connections": 0,
                "truncated": False, "reason": "Network collector unavailable.",
            }
            errors.append({"source": "network", "reason": type(exc).__name__})
        network_events = 0
        if network_scan.get("available"):
            for item in network_scan.get("connections", [])[:self.MAX_SOCKET_EVENTS]:
                remote_ip = item.get("remote_address")
                remote_port = item.get("remote_port")
                if not remote_ip or not remote_port:
                    continue
                identity = "|".join(str(item.get(key) or "") for key in (
                    "local_address", "local_port", "remote_address", "remote_port",
                    "type", "status", "pid",
                ))
                event_id = "socket-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
                event = {
                    "event_id": event_id,
                    "event_type": "network",
                    "observed_at": network_scan.get("collected_at"),
                    "host_id": host_id,
                    "source": source,
                    "source_type": "endpoint",
                    "parse_quality": 85,
                    "source_ip": item.get("local_address"),
                    "destination_ip": remote_ip,
                    "destination_port": remote_port,
                    "protocol": item.get("type", "unknown"),
                }
                try:
                    result = self.brain.analyze_telemetry_event(event)
                    network_events += int(bool(result.get("accepted")))
                    findings.extend(result.get("findings", []))
                    linked_incidents.extend(result.get("linked_incidents", []))
                except (ValueError, TypeError, KeyError) as exc:
                    errors.append({"source": "network_event", "reason": type(exc).__name__})

        unique_findings = {item["finding_id"]: item for item in findings}
        unique_incidents = {item["incident_id"]: item for item in linked_incidents}
        process_available = bool(process_scan.get("snapshot", {}).get("available"))
        auth_available = bool(auth_scan.get("available"))
        audit_applicable = platform_id == "linux"
        audit_available = bool(audit_scan.get("available")) if audit_applicable else False
        network_available = bool(network_scan.get("available"))
        source_health = {
            "endpoint_process": {
                "state": "healthy" if process_available else "unavailable",
                "events_analyzed": process_events,
            },
            "endpoint_network": {
                "state": "healthy" if network_available else "unavailable",
                "events_analyzed": network_events,
            },
            "authentication": {
                "state": "healthy" if auth_available else "unavailable",
                "events_analyzed": auth_events + auth_process_events,
            },
            "linux_audit": {
                "state": ("not_applicable" if not audit_applicable else
                          "healthy" if audit_available else "unavailable"),
                "events_analyzed": audit_process_events + audit_file_events,
            },
        }
        degraded_sources = {
            "process_event": "endpoint_process",
            "authentication": "authentication",
            "linux_audit_log": "linux_audit",
            "network_event": "endpoint_network",
        }
        for error in errors:
            source_key = degraded_sources.get(error.get("source"))
            if source_key and source_health[source_key]["state"] == "healthy":
                source_health[source_key]["state"] = "degraded"
        return {
            "status": "collected",
            "mode": "operator_triggered_read_only",
            "platform": platform_id[:24],
            "process_scan": {
                "available": bool(process_scan.get("snapshot", {}).get("available")),
                "state": process_scan.get("process_history", {}).get("state", "unavailable"),
                "observations": len(process_scan.get("process_observations", [])),
                "events_analyzed": process_events,
            },
            "authentication_scan": {
                "available": bool(auth_scan.get("available")),
                "lines_read": int(auth_scan.get("lines_read", 0) or 0),
                "records_read": int(auth_scan.get("records_read", 0) or 0),
                "events_parsed": int(auth_scan.get("events_parsed", 0) or 0),
                "events_skipped_outside_window": int(
                    auth_scan.get("events_skipped_outside_window", 0) or 0),
                "events_analyzed": auth_events,
                "process_events_analyzed": auth_process_events,
                "channels": auth_scan.get("channels", {}),
                "reason": str(auth_scan.get("reason") or "")[:160],
            },
            "audit_scan": {
                "available": bool(audit_scan.get("available")),
                "records_read": int(audit_scan.get("records_read", 0) or 0),
                "events_parsed": int(audit_scan.get("events_parsed", 0) or 0),
                "process_events_analyzed": audit_process_events,
                "file_events_analyzed": audit_file_events,
                "pending_groups": int(audit_scan.get("pending_groups", 0) or 0),
                "truncated": bool(audit_scan.get("truncated", False)),
                "reason": str(audit_scan.get("reason") or "")[:160],
            },
            "network_scan": {
                "available": bool(network_scan.get("available")),
                "connections_observed": int(network_scan.get("total_connections", 0) or 0),
                "truncated": bool(network_scan.get("truncated", False)),
                "events_analyzed": network_events,
                "reason": str(network_scan.get("reason") or "")[:160],
            },
            "findings": list(unique_findings.values())[:50],
            "linked_incidents": list(unique_incidents.values())[:50],
            "source_health": source_health,
            "errors": errors[:20],
            "limitations": [
                "Process and socket snapshots are point-in-time metadata, not continuous EDR telemetry.",
                "Linux authentication and auditd logs are parsed only when the standard files are readable; audit rules, log rotation and retention affect coverage.",
                "Linux auditd collection reads existing kernel audit records but does not install rules or start the audit service; Windows Security/System Event Log collection requires Windows and readable channel permissions.",
                "Socket inventory does not provide reliable byte direction or transfer volume.",
                "A process parent relationship is a behavioural signal, not proof of malicious execution.",
            ],
            "authority": "advisory_only",
        }


    def collect(self) -> dict:
        """Serialize manual and background collection over shared stateful adapters."""
        with self._collect_lock:
            return self._collect_once()


class EndpointTelemetryWorker:
    """Explicitly started, bounded polling loop over read-only endpoint telemetry.

    This is an in-process polling collector, not a kernel sensor or OS service.
    It is disabled until start() is called and never invokes response adapters.
    Health is based on successful collection time, not merely thread liveness.
    """

    def __init__(self, adapter, interval_seconds=30, clock=None):
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int):
            raise ValueError("interval_seconds must be an integer.")
        if not 5 <= interval_seconds <= 300:
            raise ValueError("interval_seconds must be between 5 and 300 seconds.")
        self.adapter = adapter
        self.interval_seconds = interval_seconds
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread = None
        self._cycles = 0
        self._failures = 0
        self._consecutive_failures = 0
        self._last_attempt_at = ""
        self._last_success_at = ""
        self._last_error_type = ""
        self._last_summary = {}

    def _now(self):
        value = self.clock()
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise ValueError("Telemetry worker clock must return a timezone-aware datetime.")
        return value.astimezone(timezone.utc)

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self.status()
            self._stop_event = threading.Event()
            self._thread = threading.Thread(
                target=self._run,
                name="ultron-endpoint-telemetry",
                daemon=True,
            )
            self._thread.start()
        return self.status()

    def _run(self):
        while not self._stop_event.is_set():
            try:
                result = self.adapter.collect()
                summary = {
                    "status": str(result.get("status", "unknown"))[:32],
                    "platform": str(result.get("platform", "unknown"))[:24],
                    "findings": len(result.get("findings", [])),
                    "linked_incidents": len(result.get("linked_incidents", [])),
                    "errors": len(result.get("errors", [])),
                    "source_health": result.get("source_health", {}),
                    "authority": "advisory_only",
                }
                completed_at = self._now().isoformat()
                with self._lock:
                    self._cycles += 1
                    self._last_attempt_at = completed_at
                    self._last_success_at = completed_at
                    self._consecutive_failures = 0
                    self._last_error_type = ""
                    self._last_summary = summary
            except Exception as exc:
                try:
                    attempted_at = self._now().isoformat()
                except Exception:
                    attempted_at = ""
                with self._lock:
                    self._failures += 1
                    self._consecutive_failures += 1
                    self._last_attempt_at = attempted_at
                    self._last_error_type = type(exc).__name__
                    self._last_summary = {
                        "status": "collection_error",
                        "authority": "advisory_only",
                    }
            if self._stop_event.wait(self.interval_seconds):
                break

    def stop(self, timeout_seconds=5):
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
            raise ValueError("timeout_seconds must be an integer.")
        if not 0 <= timeout_seconds <= 30:
            raise ValueError("timeout_seconds must be between 0 and 30.")
        with self._lock:
            thread = self._thread
            if thread is None:
                return self.status()
            self._stop_event.set()
        if thread is not threading.current_thread():
            thread.join(timeout_seconds)
        with self._lock:
            stopped = not thread.is_alive()
        result = self.status()
        result["stop_timed_out"] = not stopped
        return result

    def status(self):
        with self._lock:
            running = bool(self._thread and self._thread.is_alive())
            last_success = self._last_success_at
            last_attempt = self._last_attempt_at
            consecutive_failures = self._consecutive_failures
            failures = self._failures
            cycles = self._cycles
            summary = dict(self._last_summary)
            last_error_type = self._last_error_type
        age_seconds = None
        if last_success:
            try:
                success_time = datetime.fromisoformat(last_success)
                age_seconds = max(0, int((self._now() - success_time).total_seconds()))
            except (TypeError, ValueError, OverflowError):
                age_seconds = None
        freshness_limit = max(self.interval_seconds * 2, self.interval_seconds + 30)
        source_health = summary.get("source_health")
        source_states = (
            [str(item.get("state", "unknown")).lower()
             for item in source_health.values() if isinstance(item, dict)]
            if isinstance(source_health, dict) else []
        )
        coverage_degraded = any(
            state in {"unavailable", "degraded", "unknown"} for state in source_states
        )
        if not running:
            health_state = "disabled" if not last_attempt else "stopped"
        elif not last_attempt:
            health_state = "starting"
        elif consecutive_failures or coverage_degraded:
            health_state = "degraded"
        elif age_seconds is None or age_seconds > freshness_limit:
            health_state = "stale"
        else:
            health_state = "healthy"
        return {
            "running": running,
            "enabled": running,
            "mode": "in_process_read_only_polling",
            "interval_seconds": self.interval_seconds,
            "cycles": cycles,
            "failures": failures,
            "consecutive_failures": consecutive_failures,
            "last_run_at": last_attempt,
            "last_attempt_at": last_attempt,
            "last_success_at": last_success,
            "last_success_age_seconds": age_seconds,
            "freshness_limit_seconds": freshness_limit,
            "health_state": health_state,
            "last_error_type": last_error_type,
            "last_summary": summary,
            "response_authority": False,
            "kernel_sensor": False,
            "os_service": False,
        }

