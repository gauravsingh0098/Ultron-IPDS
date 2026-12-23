"""Bounded, deterministic cross-alert correlation for ULTRON.

Correlation is advisory only. Optional SQLite persistence lets the short
correlation window survive application restarts without retaining raw payloads.
"""
from __future__ import annotations

import ipaddress
import sqlite3
import time
import uuid
from collections import OrderedDict, deque
from typing import Callable

from .correlation_store import CorrelationStore


class CorrelationEngine:
    """Correlate distinct alert classes from the same source within a time window."""

    _NAMESPACE = uuid.UUID("aa7c6d7a-40d1-4c5b-b3b2-2a9e0f47e6c1")

    def __init__(
        self,
        window_seconds: int = 600,
        max_sources: int = 2048,
        max_events_per_source: int = 100,
        clock: Callable[[], float] = time.time,
        store: CorrelationStore | None = None,
    ):
        self.window_seconds = max(30, min(3600, int(window_seconds)))
        self.max_sources = max(32, min(10000, int(max_sources)))
        self.max_events_per_source = max(10, min(1000, int(max_events_per_source)))
        self._clock = clock
        self.store = store
        self._sources: OrderedDict[str, deque] = OrderedDict()
        self._storage_degraded = False

    @staticmethod
    def _category(value: object, signature: object = "") -> str:
        text = (str(value or "") + " " + str(signature or "")).lower()
        groups = (
            ("reconnaissance", ("port scan", "port_scan", "recon", "scan", "sweep")),
            ("authentication_attack", ("brute", "credential", "login", "authentication", "password")),
            ("web_exploitation", ("sqli", "sql injection", "cmdi", "command injection", "xss",
                                  "cross-site", "path traversal", "directory traversal", "exploit")),
            ("availability_attack", ("dos", "ddos", "flood", "denial of service")),
            ("lateral_movement", ("lateral", "remote service", "pass-the", "psexec")),
            ("data_exfiltration", ("exfil", "data theft", "large outbound", "egress anomaly")),
            ("malware_activity", ("malware", "ransomware", "payload", "beacon", "command and control", "c2")),
        )
        for name, tokens in groups:
            if any(token in text for token in tokens):
                return name
        cleaned = "".join(ch if ch.isalnum() else "_" for ch in str(value or "unknown").lower())
        return cleaned.strip("_")[:48] or "unknown"

    def _memory_record(self, source, category, event_id, signature, now):
        bucket = self._sources.get(source)
        if bucket is None:
            bucket = deque()
            self._sources[source] = bucket
        self._sources.move_to_end(source)
        cutoff = now - self.window_seconds
        while bucket and bucket[0]["seen_at"] < cutoff:
            bucket.popleft()
        fingerprint = (category, signature)
        if not any(item["fingerprint"] == fingerprint and now - item["seen_at"] < 30
                   for item in bucket):
            bucket.append({
                "seen_at": now, "category": category, "event_id": event_id,
                "signature": signature, "fingerprint": fingerprint,
            })
        while len(bucket) > self.max_events_per_source:
            bucket.popleft()
        while len(self._sources) > self.max_sources:
            self._sources.popitem(last=False)
        return list(bucket)

    def correlate(self, event: dict) -> dict | None:
        """Return a correlation summary when evidence crosses a defined rule."""
        if not isinstance(event, dict):
            return None
        raw_source = str(event.get("source_ip") or event.get("src") or "")
        try:
            source = str(ipaddress.ip_address(raw_source))
        except ValueError:
            return None

        now = self._clock()
        category = self._category(event.get("category"), event.get("signature"))
        event_id = str(event.get("id") or "")[:80]
        signature = str(event.get("signature") or event.get("msg") or "")[:160]

        if self.store is not None and not self._storage_degraded:
            try:
                bucket = self.store.record_event(
                    source, category, event_id, signature, now,
                    self.window_seconds, self.max_sources, self.max_events_per_source,
                )
            except (OSError, sqlite3.Error):
                self._storage_degraded = True
                bucket = self._memory_record(source, category, event_id, signature, now)
        else:
            bucket = self._memory_record(source, category, event_id, signature, now)

        categories = sorted({item["category"] for item in bucket})
        category_set = set(categories)
        rule = None
        if {"reconnaissance", "web_exploitation"} <= category_set:
            rule = ("recon_then_exploit", 18, "Reconnaissance followed by web exploitation indicators.")
        elif {"authentication_attack", "lateral_movement"} <= category_set:
            rule = ("credential_attack_then_lateral_movement", 22,
                    "Authentication attack indicators co-occur with lateral-movement indicators.")
        elif {"web_exploitation", "data_exfiltration"} <= category_set:
            rule = ("exploitation_then_exfiltration", 25,
                    "Web exploitation indicators co-occur with data-exfiltration indicators.")
        elif {"malware_activity", "data_exfiltration"} <= category_set:
            rule = ("malware_with_exfiltration", 22,
                    "Malware or beaconing indicators co-occur with data-exfiltration indicators.")
        elif len(category_set) >= 3:
            rule = ("multi_stage_activity", 12,
                    "Three or more distinct alert classes were observed from one source.")

        if rule is None:
            return None

        rule_name, bonus, rationale = rule
        first_id = next((item["event_id"] for item in bucket if item["event_id"]), "unknown")
        correlation_id = str(uuid.uuid5(self._NAMESPACE, f"{source}:{first_id}:{rule_name}"))
        return {
            "correlation_id": correlation_id,
            "rule": rule_name,
            "source_ip": source,
            "categories": categories,
            "event_count": len(bucket),
            "window_seconds": self.window_seconds,
            "score_bonus": bonus,
            "confidence": min(95, 55 + 8 * len(category_set) + 3 * max(0, len(bucket) - 2)),
            "evidence_ids": [item["event_id"] for item in bucket[-20:] if item["event_id"]],
            "rationale": rationale,
            "authority": "advisory_only",
        }

    def clear(self) -> None:
        self._sources.clear()
        if self.store is not None:
            self.store.clear()
        self._storage_degraded = False

    def status(self) -> dict:
        now = self._clock()
        if self.store is not None and not self._storage_degraded:
            try:
                counts = self.store.status(now, self.window_seconds)
                tracked_sources = counts["tracked_sources"]
                tracked_events = counts["tracked_events"]
                state = "persistent"
            except (OSError, sqlite3.Error):
                self._storage_degraded = True
                tracked_sources = len(self._sources)
                tracked_events = sum(len(bucket) for bucket in self._sources.values())
                state = "persistent_degraded"
        else:
            tracked_sources = len(self._sources)
            tracked_events = sum(len(bucket) for bucket in self._sources.values())
            state = "persistent_degraded" if self.store is not None else "process_local"
        return {
            "window_seconds": self.window_seconds,
            "tracked_sources": tracked_sources,
            "tracked_events": tracked_events,
            "max_sources": self.max_sources,
            "max_events_per_source": self.max_events_per_source,
            "state": state,
        }
