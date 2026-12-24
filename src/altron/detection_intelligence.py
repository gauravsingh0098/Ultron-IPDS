"""Explainable, bounded behavioural detections for normalized SOC telemetry.

The engine accepts metadata-only events from explicitly authorized collectors.
It stores no payloads, file contents, usernames, command lines or raw paths.
Findings are advisory and never authorize a response action.
"""
from __future__ import annotations

import hashlib
import ipaddress
import statistics
import uuid
from collections import OrderedDict, deque
from datetime import datetime, timezone
from typing import Any


EVENT_TYPES = {"network", "authentication", "process", "file", "cloud_audit"}
FILE_OPERATIONS = {"write", "rename", "delete", "create"}
AUTH_RESULTS = {"success", "failure"}
ADMIN_PORTS = {22, 445, 3389, 5985, 5986}
SUSPICIOUS_CHILDREN = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "bash", "sh"}
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}


def _bounded_int(value: Any, low: int, high: int, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer.")
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"{field} must be an integer.") from None
    if number < low or number > high:
        raise ValueError(f"{field} is outside the supported range.")
    return number


def _safe_label(value: Any, limit: int = 80) -> str:
    text = str(value or "").strip().lower()
    return "".join(ch for ch in text if ch.isalnum() or ch in "._:-")[:limit]


def _pseudonym(value: Any, prefix: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.lower() == "unknown":
        return "unknown"
    return prefix + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def _timestamp(value: Any) -> str:
    if value in (None, ""):
        return datetime.now(timezone.utc).isoformat()
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError, OverflowError):
        raise ValueError("observed_at must be an ISO-8601 timestamp.") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


class DetectionIntelligence:
    """Bounded event-window detectors for ransomware, identity, lateral and egress."""

    MAX_EVENTS = 5000
    MAX_HOSTS = 1024
    WINDOW_SECONDS = 600
    RANSOMWARE_WINDOW_SECONDS = 60
    RANSOMWARE_FILE_THRESHOLD = 50
    EXFIL_BYTES_THRESHOLD = 10_000_000

    def __init__(self, clock=None):
        import time
        self._clock = clock or time.time
        self._events = deque(maxlen=self.MAX_EVENTS)
        self._host_baselines: OrderedDict[str, deque] = OrderedDict()
        self._seen_ids = deque(maxlen=self.MAX_EVENTS)
        self._seen_set = set()
        self._lateral_candidates = deque(maxlen=self.MAX_EVENTS)
        self._degraded = False

    @staticmethod
    def normalize_event(raw: dict) -> dict:
        if not isinstance(raw, dict):
            raise ValueError("Telemetry event must be an object.")
        event_type = str(raw.get("event_type") or "").strip().lower()
        if event_type not in EVENT_TYPES:
            raise ValueError("Unsupported telemetry event_type.")
        event_id = _pseudonym(raw.get("event_id") or uuid.uuid4(), "event-")
        if not event_id.strip():
            raise ValueError("event_id cannot be empty.")
        source_ip = None
        destination_ip = None
        for key in ("source_ip", "destination_ip"):
            value = raw.get(key)
            if value in (None, ""):
                continue
            try:
                normalized = str(ipaddress.ip_address(str(value)))
            except ValueError:
                raise ValueError(f"{key} must be a valid IP address.") from None
            if key == "source_ip":
                source_ip = normalized
            else:
                destination_ip = normalized

        result = {
            "event_id": event_id,
            "event_type": event_type,
            "observed_at": _timestamp(raw.get("observed_at")),
            "host_id": _pseudonym(raw.get("host_id") or "unknown", "host-"),
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "identity_ref": _pseudonym(raw.get("identity_ref"), "identity-"),
            "action": "other",
        }
        if event_type == "network":
            result["destination_port"] = (
                _bounded_int(raw["destination_port"], 1, 65535, "destination_port")
                if raw.get("destination_port") is not None else None
            )
            result["bytes_out"] = _bounded_int(raw.get("bytes_out", 0), 0, 10**12, "bytes_out")
            protocol = _safe_label(raw.get("protocol") or "unknown", 16)
            result["protocol"] = protocol if protocol in {"tcp", "udp", "icmp", "http", "https", "unknown"} else "other"
        elif event_type == "authentication":
            outcome = str(raw.get("outcome") or "").lower()
            if outcome not in AUTH_RESULTS:
                raise ValueError("Authentication outcome must be success or failure.")
            result["outcome"] = outcome
            result["remote"] = bool(raw.get("remote", False))
            action = _safe_label(raw.get("action"), 48)
            result["action"] = action if action in {"remote_logon", "remote_login", "interactive_remote_logon", "login", "account_created", "privilege_escalated"} else "other"
        elif event_type == "file":
            operation = str(raw.get("operation") or "").lower()
            if operation not in FILE_OPERATIONS:
                raise ValueError("Unsupported file operation.")
            result["operation"] = operation
            result["file_count"] = _bounded_int(raw.get("file_count", 1), 1, 100000, "file_count")
        elif event_type == "process":
            process_name = str(raw.get("process_name") or "").replace("\\", "/").rsplit("/", 1)[-1]
            parent_process = str(raw.get("parent_process") or "").replace("\\", "/").rsplit("/", 1)[-1]
            result["process_name"] = _safe_label(process_name, 100)
            result["parent_process"] = _safe_label(parent_process, 100)
            action = _safe_label(raw.get("action"), 48)
            result["action"] = action if action in {"service_created", "process_start", "process_exit"} else "other"
        elif event_type == "cloud_audit":
            action = _safe_label(raw.get("action"), 48)
            result["action"] = action if action in {"role_granted", "privilege_escalated", "access_policy_changed", "bulk_download"} else "other"
        return result

    def _append(self, event: dict, now: float) -> None:
        if len(self._seen_ids) == self._seen_ids.maxlen:
            expired = self._seen_ids[0]
            self._seen_set.discard(expired)
        self._seen_ids.append(event["event_id"])
        self._seen_set.add(event["event_id"])
        self._events.append((now, event))
        cutoff = now - self.WINDOW_SECONDS
        while self._lateral_candidates and self._lateral_candidates[0][0] < cutoff:
            self._lateral_candidates.popleft()

    def _finding(self, rule_id: str, severity: str, confidence: int,
                 events: list[dict], rationale: str) -> dict:
        return {
            "finding_id": str(uuid.uuid5(uuid.NAMESPACE_URL,
                rule_id + ":" + ":".join(sorted(event["event_id"] for event in events)))),
            "rule_id": rule_id,
            "severity": severity,
            "confidence": max(0, min(100, int(confidence))),
            "event_ids": [event["event_id"] for event in events[-20:]],
            "host_id": events[-1].get("host_id", "unknown"),
            "source_ip": events[-1].get("source_ip"),
            "rationale": rationale[:300],
            "authority": "advisory_only",
            "requires_analyst_validation": True,
        }

    def analyze(self, raw: dict) -> dict:
        event = self.normalize_event(raw)
        if event["event_id"] in self._seen_set:
            return {"accepted": False, "duplicate": True, "event": event, "findings": [],
                    "authority": "advisory_only"}
        now = float(self._clock())
        self._append(event, now)
        recent = [item for seen, item in self._events if 0 <= now - seen <= self.WINDOW_SECONDS]
        findings = []
        host = event["host_id"]

        if event["event_type"] == "authentication" and event["outcome"] == "failure":
            failures = [item for item in recent if item["event_type"] == "authentication"
                        and item.get("outcome") == "failure"
                        and item.get("source_ip") == event.get("source_ip")
                        and event.get("source_ip")]
            identities = {item["identity_ref"] for item in failures if item.get("identity_ref")}
            if len(failures) >= 5 and len(identities) >= 3:
                findings.append(self._finding(
                    "ULTRON.IDENTITY.PASSWORD_SPRAY", "HIGH", 78, failures,
                    "Repeated failed authentication against multiple pseudonymous identity references from one source within the bounded window."
                ))

        if event["event_type"] == "network" and event.get("destination_port") in ADMIN_PORTS:
            self._lateral_candidates.append((now, event))
        if event["event_type"] in {"authentication", "process"} and event.get("action") in {
            "service_created", "remote_logon", "remote_login", "interactive_remote_logon"
        }:
            candidates = [item for seen, item in self._lateral_candidates
                          if 0 <= now - seen <= self.WINDOW_SECONDS and item.get("host_id") == host]
            if candidates:
                chain = candidates + [event]
                findings.append(self._finding(
                    "ULTRON.LATERAL.REMOTE_ADMIN_ACTIVITY", "HIGH", 72, chain,
                    "Remote administrative network activity co-occurred with a remote logon or service-creation event on the same host."
                ))

        if event["event_type"] == "file":
            file_events = [item for item in recent if item["event_type"] == "file"
                           and item.get("host_id") == host
                           and item.get("operation") in {"write", "rename", "delete"}]
            activity_count = sum(item.get("file_count", 1) for item in file_events)
            if activity_count >= self.RANSOMWARE_FILE_THRESHOLD:
                findings.append(self._finding(
                    "ULTRON.RANSOMWARE.FILE_ACTIVITY_BURST", "HIGH", 75, file_events,
                    f"Metadata indicates {activity_count} write/rename/delete operations within the short activity window; file contents and paths were not collected."
                ))

        if event["event_type"] == "network":
            bytes_out = event.get("bytes_out", 0)
            baselines = self._host_baselines.setdefault(host, deque(maxlen=32))
            self._host_baselines.move_to_end(host)
            while len(self._host_baselines) > self.MAX_HOSTS:
                self._host_baselines.popitem(last=False)
            known_destinations = {item.get("destination_ip") for item in recent
                                  if item.get("host_id") == host and item.get("destination_ip")
                                  and item.get("event_id") != event["event_id"]}
            if bytes_out >= self.EXFIL_BYTES_THRESHOLD and event.get("destination_ip") not in known_destinations:
                findings.append(self._finding(
                    "ULTRON.EXFIL.LARGE_EGRESS_NEW_DESTINATION", "HIGH", 70, [event],
                    "Large outbound byte metadata was observed to a destination not present in the retained host window; content was not inspected."
                ))
            if len(baselines) >= 5:
                median = statistics.median(baselines)
                threshold = max(median * 3, median + 1_000_000, 5_000_000)
                if bytes_out > threshold:
                    findings.append(self._finding(
                        "ULTRON.BEHAVIOR.NETWORK_EGRESS_BASELINE", "MEDIUM", 65, [event],
                        "Outbound byte metadata exceeded the host's bounded rolling baseline threshold."
                    ))
            baselines.append(bytes_out)

        if event["event_type"] == "process":
            parent = event.get("parent_process", "")
            child = event.get("process_name", "")
            if parent in OFFICE_PARENTS and child in SUSPICIOUS_CHILDREN:
                findings.append(self._finding(
                    "ULTRON.PROCESS.OFFICE_SPAWNED_SCRIPT", "HIGH", 76, [event],
                    "An office application parent was observed launching a script interpreter; command lines and file paths were not collected."
                ))

        if event["event_type"] == "cloud_audit" and event.get("action") in {
            "role_granted", "privilege_escalated", "access_policy_changed", "bulk_download"
        }:
            findings.append(self._finding(
                "ULTRON.CLOUD.SENSITIVE_AUDIT_ACTION", "MEDIUM", 68, [event],
                "A sensitive cloud audit action was reported by the configured telemetry source; source coverage and actor authorization require review."
            ))

        return {
            "accepted": True, "duplicate": False, "event": event,
            "findings": findings, "authority": "advisory_only",
            "state": self.status(),
        }

    def status(self) -> dict:
        return {
            "state": "process_local_bounded_window",
            "events_retained": len(self._events),
            "max_events": self.MAX_EVENTS,
            "tracked_hosts": len(self._host_baselines),
            "window_seconds": self.WINDOW_SECONDS,
            "ransomware_file_threshold": self.RANSOMWARE_FILE_THRESHOLD,
            "large_egress_threshold_bytes": self.EXFIL_BYTES_THRESHOLD,
            "supported_event_types": sorted(EVENT_TYPES),
            "persistent": False,
            "response_authority": False,
        }
