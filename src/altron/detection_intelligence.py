"""Explainable, bounded behavioural detections for normalized SOC telemetry.

The engine accepts metadata-only events from explicitly authorized collectors.
It stores no payloads, file contents, usernames, command lines or raw paths.
Findings are advisory and never authorize a response action.
"""
from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import statistics
import uuid
from collections import OrderedDict, deque
from datetime import datetime, timezone
from typing import Any


EVENT_TYPES = {"network", "authentication", "process", "file", "cloud_audit", "data_access", "vulnerability", "posture"}
FILE_OPERATIONS = {"write", "rename", "delete", "create"}
AUTH_RESULTS = {"success", "failure"}
ADMIN_PORTS = {22, 445, 3389, 5985, 5986}
SUSPICIOUS_CHILDREN = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "bash", "sh"}
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SOURCE_TYPES = {"endpoint", "network", "identity", "cloud", "file_integrity", "vulnerability", "operator", "unknown"}
SOURCE_IDS = {"linux_endpoint", "windows_endpoint", "linux_auth_log", "windows_security_log", "windows_system_log", "ipds_network", "identity_provider",
              "cloud_audit", "file_integrity", "vulnerability_feed", "suricata_eve", "operator", "unknown"}
ASSET_CRITICALITY = {"low": 0, "medium": 5, "high": 10, "critical": 15}
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,8}$", re.IGNORECASE)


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



def _bounded_float(value: Any, low: float, high: float, field: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{field} must be numeric.")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"{field} must be numeric.") from None
    if not math.isfinite(number) or number < low or number > high:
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
        self._posture_baselines: OrderedDict[str, deque] = OrderedDict()
        self._source_stats: OrderedDict[str, dict] = OrderedDict()
        self._last_emitted: OrderedDict[str, float] = OrderedDict()
        self.FINDING_COOLDOWN_SECONDS = 300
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
            "asset_ref": _pseudonym(raw.get("asset_ref"), "asset-"),
            "source_type": str(raw.get("source_type") or "operator").lower(),
            "source": str(raw.get("source") or "operator").lower(),
            "parse_quality": _bounded_int(raw.get("parse_quality", 100), 0, 100, "parse_quality"),
            "asset_criticality": str(raw.get("asset_criticality") or "unknown").lower(),
            "action": "other",
        }
        if result["source_type"] not in SOURCE_TYPES:
            result["source_type"] = "unknown"
        if result["source"] not in SOURCE_IDS:
            result["source"] = "unknown"
        if result["asset_criticality"] not in ASSET_CRITICALITY:
            result["asset_criticality"] = "unknown"
        if event_type == "network":
            result["destination_port"] = (
                _bounded_int(raw["destination_port"], 1, 65535, "destination_port")
                if raw.get("destination_port") is not None else None
            )
            result["bytes_out"] = (
                _bounded_int(raw.get("bytes_out"), 0, 10**12, "bytes_out")
                if raw.get("bytes_out") is not None else None
            )
            protocol = _safe_label(raw.get("protocol") or "unknown", 16)
            result["protocol"] = protocol if protocol in {"tcp", "udp", "icmp", "http", "https", "unknown"} else "other"
            if raw.get("alert_signature_id") is not None:
                result["alert_signature_id"] = _bounded_int(
                    raw["alert_signature_id"], 1, 2_147_483_647, "alert_signature_id"
                )
            if raw.get("alert_severity") is not None:
                result["alert_severity"] = _bounded_int(
                    raw["alert_severity"], 1, 3, "alert_severity"
                )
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
            result["action"] = action if action in {"service_created", "process_start", "process_exit", "process_observed"} else "other"
        elif event_type == "cloud_audit":
            action = _safe_label(raw.get("action"), 48)
            result["action"] = action if action in {"role_granted", "privilege_escalated", "access_policy_changed", "bulk_download"} else "other"
        elif event_type == "data_access":
            access_type = str(raw.get("access_type") or "").lower()
            resource_class = str(raw.get("resource_class") or "unknown").lower()
            if access_type not in {"read", "download", "export", "delete", "write", "share"}:
                raise ValueError("Unsupported data access type.")
            if resource_class not in {"public", "internal", "sensitive", "restricted", "unknown"}:
                resource_class = "unknown"
            result["access_type"] = access_type
            result["resource_class"] = resource_class
            result["bytes_read"] = _bounded_int(raw.get("bytes_read", 0), 0, 10**12, "bytes_read")
            result["record_count"] = _bounded_int(raw.get("record_count", 0), 0, 10**9, "record_count")
        elif event_type == "vulnerability":
            cve = str(raw.get("cve") or "").upper()
            if not CVE_PATTERN.fullmatch(cve):
                raise ValueError("A valid CVE identifier is required.")
            result["cve"] = cve
            result["cvss"] = _bounded_float(raw.get("cvss", 0), 0, 10, "cvss")
            result["internet_exposed"] = raw.get("internet_exposed") is True
            result["known_exploited"] = raw.get("known_exploited") is True
        elif event_type == "posture":
            result["posture_score"] = _bounded_int(raw.get("posture_score"), 0, 100, "posture_score")
            result["failed_controls"] = _bounded_int(raw.get("failed_controls", 0), 0, 10000, "failed_controls")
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
            "event_refs": [{
                "event_id": item["event_id"],
                "observed_at": item["observed_at"],
                "source": item["source"],
                "source_type": item["source_type"],
                "parse_quality": item["parse_quality"],
            } for item in events[-20:]],
            "host_id": events[-1].get("host_id", "unknown"),
            "asset_ref": events[-1].get("asset_ref", ""),
            "asset_criticality": events[-1].get("asset_criticality", "unknown"),
            "identity_ref": events[-1].get("identity_ref", ""),
            "source_ip": events[-1].get("source_ip"),
            "destination_ip": events[-1].get("destination_ip"),
            "cve": events[-1].get("cve", ""),
            "action": events[-1].get("action", "other"),
            "process_name": events[-1].get("process_name", ""),
            "alert_signature_id": events[-1].get("alert_signature_id"),
            "alert_severity": events[-1].get("alert_severity"),
            "resource_class": events[-1].get("resource_class", "unknown"),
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
        source_key = event["source"] + ":" + event["source_type"]
        source_stats = self._source_stats.setdefault(
            source_key, {"source": event["source"], "source_type": event["source_type"],
                         "events": 0, "last_seen": event["observed_at"],
                         "last_parse_quality": event["parse_quality"]})
        source_stats["events"] += 1
        source_stats["last_seen"] = event["observed_at"]
        source_stats["last_parse_quality"] = event["parse_quality"]
        self._source_stats.move_to_end(source_key)
        while len(self._source_stats) > 64:
            self._source_stats.popitem(last=False)
        recent = [item for seen, item in self._events if 0 <= now - seen <= self.WINDOW_SECONDS]
        findings = []
        host = event["host_id"]

        if (event["event_type"] == "network"
                and event["source"] == "suricata_eve"
                and event.get("alert_signature_id") is not None):
            severity = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}.get(
                event.get("alert_severity"), "MEDIUM"
            )
            findings.append(self._finding(
                "ULTRON.SURICATA.EVE_ALERT", severity, 85, [event],
                f"Suricata EVE reported alert signature ID {event['alert_signature_id']}; validate sensor policy, signature context and network attribution."
            ))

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
        remote_auth = (
            event["event_type"] == "authentication"
            and event.get("remote") is True
            and event.get("outcome") == "success"
            and event.get("action") in {"remote_logon", "remote_login", "interactive_remote_logon"}
        )
        service_creation = (
            event["event_type"] == "process"
            and event.get("action") == "service_created"
        )
        if remote_auth or service_creation:
            candidates = [
                item for seen, item in self._lateral_candidates
                if 0 <= now - seen <= self.WINDOW_SECONDS
                and item.get("host_id") == host
                and (not item.get("source_ip") or not event.get("source_ip")
                     or item.get("source_ip") == event.get("source_ip"))
            ]
            if candidates:
                chain = candidates + [event]
                findings.append(self._finding(
                    "ULTRON.LATERAL.REMOTE_ADMIN_ACTIVITY", "HIGH", 72, chain,
                    "Remote administrative network metadata co-occurred with an explicitly remote logon or service-creation observation on the same host; verify source attribution and authorization."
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
            bytes_out = event.get("bytes_out")
            if bytes_out is not None:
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

        if event["event_type"] == "process" and event.get("action") == "service_created":
            findings.append(self._finding(
                "ULTRON.PERSISTENCE.SERVICE_CREATED", "MEDIUM", 62, [event],
                "The operating system reported a new service installation; validate the software publisher, change record and service authorization. Service names, binary paths and account names were not retained."
            ))

        if event["event_type"] == "cloud_audit" and event.get("action") in {
            "role_granted", "privilege_escalated", "access_policy_changed", "bulk_download"
        }:
            findings.append(self._finding(
                "ULTRON.CLOUD.SENSITIVE_AUDIT_ACTION", "MEDIUM", 68, [event],
                "A sensitive cloud audit action was reported by the configured telemetry source; source coverage and actor authorization require review."
            ))

        if event["event_type"] == "data_access" and event.get("identity_ref"):
            access_events = [
                item for item in recent
                if item["event_type"] == "data_access"
                and item.get("identity_ref") == event["identity_ref"]
                and item.get("resource_class") in {"sensitive", "restricted"}
            ]
            total_bytes = sum(item.get("bytes_read", 0) for item in access_events)
            total_records = sum(item.get("record_count", 0) for item in access_events)
            if len(access_events) >= 10 or total_bytes >= 20_000_000 or total_records >= 100_000:
                findings.append(self._finding(
                    "ULTRON.INSIDER.SENSITIVE_DATA_ACCESS_BURST", "HIGH", 70,
                    access_events,
                    "A pseudonymous identity generated an unusual volume of sensitive/restricted data-access metadata in the bounded window; authorization and business context require analyst review."
                ))

        if event["event_type"] == "vulnerability":
            criticality_bonus = ASSET_CRITICALITY.get(event["asset_criticality"], 0)
            priority_score = min(100, int(round(
                event["cvss"] * 6 + criticality_bonus
                + (10 if event["internet_exposed"] else 0)
                + (25 if event["known_exploited"] else 0)
            )))
            if priority_score >= 45:
                severity = "CRITICAL" if priority_score >= 85 else (
                    "HIGH" if priority_score >= 70 else "MEDIUM")
                findings.append(self._finding(
                    "ULTRON.VULN.EXPOSURE_PRIORITIZATION", severity,
                    90 if event["known_exploited"] else 75, [event],
                    f"{event['cve']} priority score {priority_score}/100 combines CVSS, asset criticality, internet exposure and known-exploitation metadata. Validate scanner provenance and patch applicability."
                ))

        if event["event_type"] == "posture":
            posture_key = event.get("asset_ref") or host
            baseline = self._posture_baselines.setdefault(posture_key, deque(maxlen=32))
            self._posture_baselines.move_to_end(posture_key)
            while len(self._posture_baselines) > self.MAX_HOSTS:
                self._posture_baselines.popitem(last=False)
            if len(baseline) >= 3:
                prior_median = statistics.median(baseline)
                if prior_median - event["posture_score"] >= 15:
                    findings.append(self._finding(
                        "ULTRON.POSTURE.RISK_REGRESSION", "MEDIUM", 68, [event],
                        f"Posture score fell by at least 15 points from the prior rolling median ({prior_median:.0f} to {event['posture_score']}); this is a trend indicator, not a forecast or confirmed compromise."
                    ))
            baseline.append(event["posture_score"])

        emitted = []
        suppressed = 0
        for finding in findings:
            identity_scope = (
                finding.get("identity_ref", "")
                if str(finding.get("rule_id", "")).startswith("ULTRON.INSIDER.")
                else ""
            )
            cooldown_key = "|".join(str(value or "") for value in (
                finding.get("rule_id"), finding.get("host_id"),
                finding.get("source_ip"), finding.get("destination_ip"),
                identity_scope, finding.get("asset_ref"), finding.get("cve"),
                finding.get("action"), finding.get("process_name"),
                finding.get("resource_class"),
            ))
            previous = self._last_emitted.get(cooldown_key)
            if previous is not None and 0 <= now - previous < self.FINDING_COOLDOWN_SECONDS:
                suppressed += 1
                self._last_emitted.move_to_end(cooldown_key)
                continue
            self._last_emitted[cooldown_key] = now
            self._last_emitted.move_to_end(cooldown_key)
            emitted.append(finding)
        while len(self._last_emitted) > 4096:
            self._last_emitted.popitem(last=False)

        return {
            "accepted": True, "duplicate": False, "event": event,
            "findings": emitted, "suppressed_findings": suppressed,
            "authority": "advisory_only",
            "state": self.status(),
        }

    def status(self) -> dict:
        now = datetime.now(timezone.utc)
        seen = {}
        for item in self._source_stats.values():
            row = dict(item)
            try:
                observed = datetime.fromisoformat(str(row["last_seen"]).replace("Z", "+00:00"))
                if observed.tzinfo is None:
                    observed = observed.replace(tzinfo=timezone.utc)
                age = max(0, int((now - observed.astimezone(timezone.utc)).total_seconds()))
                row["last_seen_age_seconds"] = age
                row["freshness"] = "stale" if age > 900 else "fresh"
            except (TypeError, ValueError, OverflowError):
                row["last_seen_age_seconds"] = None
                row["freshness"] = "unknown"
            seen[row["source"]] = row
        expected_sources = (
            "linux_endpoint", "windows_endpoint", "linux_auth_log", "windows_security_log", "windows_system_log", "ipds_network",
            "identity_provider", "cloud_audit", "file_integrity",
            "vulnerability_feed", "operator",
        )
        coverage = [
            seen.get(source, {
                "source": source, "events": 0, "last_seen": None,
                "last_seen_age_seconds": None, "freshness": "not_seen",
                "last_parse_quality": None,
            })
            for source in expected_sources
        ]
        return {
            "state": "process_local_bounded_window",
            "events_retained": len(self._events),
            "max_events": self.MAX_EVENTS,
            "tracked_hosts": len(self._host_baselines),
            "window_seconds": self.WINDOW_SECONDS,
            "finding_cooldown_seconds": self.FINDING_COOLDOWN_SECONDS,
            "ransomware_file_threshold": self.RANSOMWARE_FILE_THRESHOLD,
            "large_egress_threshold_bytes": self.EXFIL_BYTES_THRESHOLD,
            "supported_event_types": sorted(EVENT_TYPES),
            "source_coverage": coverage,
            "posture_baseline_hosts": len(self._posture_baselines),
            "persistent": False,
            "response_authority": False,
            "quality_note": "Coverage and parsing quality describe only received events; missing or stale sources are not evidence of absence.",
        }

    @staticmethod
    def evaluate_labeled_scenarios(scenarios):
        """Measure rule-level outcomes on explicitly labelled fixture scenarios."""
        if not isinstance(scenarios, list) or not scenarios or len(scenarios) > 500:
            raise ValueError("Provide between 1 and 500 labelled scenarios.")
        evaluated = []
        universe = set()
        for scenario in scenarios:
            if not isinstance(scenario, dict) or not isinstance(scenario.get("events"), list):
                raise ValueError("Each scenario must contain an events list.")
            if len(scenario["events"]) > 500:
                raise ValueError("A labelled scenario is limited to 500 events.")
            expected_raw = scenario.get("expected_rules", [])
            if not isinstance(expected_raw, list) or len(expected_raw) > 100:
                raise ValueError("Expected rule identifiers must be a bounded list.")
            if any(not isinstance(rule, str) or not rule or len(rule) > 100
                   for rule in expected_raw):
                raise ValueError("Expected rule identifiers must be bounded strings.")
            expected = set(expected_raw)
            engine = DetectionIntelligence()
            predicted = set()
            for event in scenario["events"][:500]:
                result = engine.analyze(event)
                predicted.update(item["rule_id"] for item in result.get("findings", []))
            universe.update(expected | predicted)
            evaluated.append((expected, predicted))
        metrics = {}
        for rule in sorted(universe):
            tp = sum(rule in expected and rule in predicted for expected, predicted in evaluated)
            fp = sum(rule not in expected and rule in predicted for expected, predicted in evaluated)
            fn = sum(rule in expected and rule not in predicted for expected, predicted in evaluated)
            tn = len(evaluated) - tp - fp - fn
            precision = tp / (tp + fp) if tp + fp else 0.0
            recall = tp / (tp + fn) if tp + fn else 0.0
            fpr = fp / (fp + tn) if fp + tn else 0.0
            metrics[rule] = {
                "true_positive": tp, "false_positive": fp,
                "false_negative": fn, "true_negative": tn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "false_positive_rate": round(fpr, 4),
            }
        return {
            "scope": "labelled_fixture_scenarios_only",
            "scenario_count": len(evaluated),
            "rule_metrics": metrics,
            "production_quality_claim": False,
        }
