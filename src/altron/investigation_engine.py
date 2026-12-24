"""Bounded, evidence-linked investigation workflows for ULTRON.

This service consumes persisted, normalized incident metadata only. It does not
collect new telemetry, execute queries against arbitrary systems, or perform
response actions. Missing telemetry is represented as an explicit gap.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any


def _timestamp(value: Any) -> str:
    text = str(value or "")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return ""


class InvestigationEngine:
    """Build reproducible investigation records from bounded persisted context."""

    MAX_INCIDENTS = 250
    MAX_EVIDENCE = 50
    MAX_QUERY_LENGTH = 160

    def __init__(self, incident_store, evidence_reference_store, correlator=None,
                 case_memory=None):
        self.incident_store = incident_store
        self.evidence_reference_store = evidence_reference_store
        self.correlator = correlator
        self.case_memory = case_memory

    @staticmethod
    def _safe_text(value: Any, limit: int = 240) -> str:
        text = str(value or "")
        text = re.sub(r"(?i)(authorization\s*[:=]\s*(?:basic|bearer)\s+)[^\s,;]+",
                      r"\1[REDACTED]", text)
        text = re.sub(r"(?i)(password|passwd|pwd|token|api[_-]?key|client[_-]?secret|secret)\s*[:=]\s*[^&\s,;]+",
                      r"\1=[REDACTED]", text)
        return text[:limit]

    def _related_incidents(self, incident: dict) -> list[dict]:
        page = self.incident_store.list_incidents(limit=self.MAX_INCIDENTS, offset=0)
        source = str(incident.get("source_ip") or "")
        if source.lower() == "unknown":
            source = ""
        correlation_id = (incident.get("correlation") or {}).get("correlation_id")
        related = []
        for candidate in page:
            if candidate.get("id") == incident.get("id"):
                related.append(candidate)
                continue
            candidate_correlation = (candidate.get("correlation") or {}).get("correlation_id")
            if (source and candidate.get("source_ip") == source) or (
                correlation_id and candidate_correlation == correlation_id
            ):
                related.append(candidate)
        related.sort(key=lambda item: (_timestamp(item.get("timestamp")), str(item.get("id"))))
        return related[-self.MAX_INCIDENTS:]

    def run(self, incident_id: str) -> dict:
        key = str(incident_id or "")[:80]
        incident = self.incident_store.get_incident(key)
        if incident is None:
            raise KeyError("Unknown ULTRON incident.")

        related = self._related_incidents(incident)
        correlation = incident.get("correlation")
        evidence_refs = []
        seen_refs = set()
        raw_refs = incident.get("evidence_refs", [])
        if isinstance(raw_refs, list):
            for ref in raw_refs[:20]:
                if isinstance(ref, dict) and ref.get("id") and ref["id"] not in seen_refs:
                    evidence_refs.append(dict(ref))
                    seen_refs.add(ref["id"])
        for record in self.evidence_reference_store.get_for_incident(key, limit=30):
            ref = record.get("reference")
            if isinstance(ref, dict) and ref.get("id") and ref["id"] not in seen_refs:
                evidence_refs.append(ref)
                seen_refs.add(ref["id"])
        evidence_refs = evidence_refs[:self.MAX_EVIDENCE]

        timeline = []
        for item in related:
            timeline.append({
                "timestamp": _timestamp(item.get("timestamp")),
                "incident_id": self._safe_text(item.get("id"), 80),
                "event_type": self._safe_text(item.get("category") or "security_alert", 60),
                "severity": self._safe_text(item.get("severity"), 16),
                "summary": self._safe_text(item.get("signature") or item.get("category"), 180),
                "source_ip": self._safe_text(item.get("source_ip"), 64),
                "evidence_ids": [
                    self._safe_text(ref.get("id"), 80)
                    for ref in (item.get("evidence_refs") or [])
                    if isinstance(ref, dict) and ref.get("id")
                ][:10],
            })
        timeline.sort(key=lambda event: (event["timestamp"], event["incident_id"]))

        facts = [
            f"Incident {key} is persisted with severity {incident.get('severity', 'unknown')}.",
            f"Detection category: {self._safe_text(incident.get('category') or 'unknown', 80)}.",
            f"Observed source address: {self._safe_text(incident.get('source_ip') or 'unknown', 64)}.",
            f"Related persisted incidents in bounded history: {len(related)}.",
        ]
        if correlation:
            facts.append("Correlation rule observed: " + self._safe_text(correlation.get("rule"), 80) +
                         "; this is advisory context, not attribution.")
        if evidence_refs:
            facts.append(f"Attached metadata-only evidence references: {len(evidence_refs)}.")
        gaps = []
        if not evidence_refs:
            gaps.append("No evidence artifact references are attached to this incident.")
        if not correlation:
            gaps.append("No cross-alert correlation was recorded for this incident.")
        gaps.extend([
            "No live endpoint, identity-provider, cloud-audit, or authentication source was queried by this workflow.",
            "No provider-backed reputation lookup was performed.",
            "The bounded incident history may omit events outside the retained page or correlation window.",
        ])

        hypotheses = []
        if correlation:
            hypotheses.append({
                "statement": "The correlated alert classes may represent a multi-stage activity sequence.",
                "supporting_evidence_ids": list(correlation.get("evidence_ids", []))[:20],
                "confidence": min(75, int(correlation.get("confidence", 0))),
                "status": "hypothesis_requires_validation",
            })
        elif str(incident.get("severity", "")).upper() in {"HIGH", "CRITICAL"}:
            hypotheses.append({
                "statement": "The alert warrants corroboration before assigning a root cause.",
                "supporting_evidence_ids": [key], "confidence": 35,
                "status": "hypothesis_requires_validation",
            })

        root_cause_candidates = []
        if correlation:
            root_cause_candidates.append({
                "candidate": self._safe_text(correlation.get("rule"), 80),
                "basis": "Deterministic correlation of persisted alert categories.",
                "supporting_incident_ids": [event["incident_id"] for event in timeline][:20],
                "confidence": min(75, int(correlation.get("confidence", 0))),
                "status": "unconfirmed",
            })
        else:
            root_cause_candidates.append({
                "candidate": "undetermined",
                "basis": "Available incident metadata is insufficient to rank a root cause.",
                "supporting_incident_ids": [key], "confidence": 20,
                "status": "insufficient_evidence",
            })

        return {
            "schema_version": 1, "incident_id": key,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "workflow": ["plan", "collect_persisted_context", "correlate", "cross_check", "report"],
            "authority": "read_only_advisory", "observed_facts": facts,
            "timeline": timeline[-self.MAX_INCIDENTS:],
            "related_incident_ids": [event["incident_id"] for event in timeline],
            "correlation": correlation, "hypotheses": hypotheses,
            "root_cause_candidates": root_cause_candidates,
            "evidence_refs": evidence_refs, "evidence_gaps": gaps,
            "investigation_quality": {
                "evidence_linked": bool(evidence_refs or correlation),
                "timeline_event_count": len(timeline), "evidence_gap_count": len(gaps),
                "unconfirmed_hypotheses": len(hypotheses),
                "missing_telemetry_is_not_negative_evidence": True,
            },
            "confidence": min(75, int(correlation.get("confidence", 35))) if correlation else 35,
            "limitations": [
                "Only persisted normalized incident metadata and evidence-reference metadata were used.",
                "No packet payload, file content, credential, or raw log record was read into this report.",
                "Correlation and root-cause candidates are not proof of attribution or compromise.",
                "No response action was planned or executed.",
            ],
        }

    def threat_hunt(self, query: str, limit: int = 50) -> dict:
        text = self._safe_text(query, self.MAX_QUERY_LENGTH).strip().lower()
        if not text:
            raise ValueError("Enter a threat-hunting query.")
        tokens = [token for token in re.findall(r"[a-z0-9_.:-]+", text) if len(token) > 1][:12]
        if not tokens:
            raise ValueError("Threat-hunting query contains no searchable terms.")
        page = self.incident_store.list_incidents(limit=self.MAX_INCIDENTS, offset=0)
        matches = []
        for item in page:
            haystack = " ".join((str(item.get("id", "")), str(item.get("source_ip", "")),
                str(item.get("severity", "")), str(item.get("category", "")),
                str(item.get("signature", "")))).lower()
            if all(token in haystack for token in tokens):
                matches.append({
                    "incident_id": self._safe_text(item.get("id"), 80),
                    "timestamp": _timestamp(item.get("timestamp")),
                    "severity": self._safe_text(item.get("severity"), 16),
                    "category": self._safe_text(item.get("category"), 80),
                    "source_ip": self._safe_text(item.get("source_ip"), 64),
                    "summary": self._safe_text(item.get("signature") or item.get("category"), 180),
                })
        matches.sort(key=lambda item: (item["timestamp"], item["incident_id"]), reverse=True)
        bounded_limit = max(1, min(100, int(limit)))
        return {
            "query": text, "source": "persisted_normalized_incidents", "read_only": True,
            "searched_records": len(page), "match_count": len(matches),
            "results": matches[:bounded_limit],
            "limitations": [
                "Search is restricted to the newest bounded persisted incident page.",
                "No arbitrary SQL, live endpoint query, external search, or host command was executed.",
            ],
        }

    @staticmethod
    def report(investigation: dict, report_type: str = "technical") -> dict:
        if not isinstance(investigation, dict):
            raise ValueError("An investigation result is required.")
        kind = str(report_type or "technical").lower()
        if kind not in {"technical", "executive", "audit"}:
            raise ValueError("Report type must be technical, executive, or audit.")
        common = {
            "report_type": kind, "incident_id": str(investigation.get("incident_id", ""))[:80],
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "authority": "read_only_advisory",
            "evidence_gaps": list(investigation.get("evidence_gaps", []))[:20],
            "confidence": max(0, min(100, int(investigation.get("confidence", 0) or 0))),
        }
        if kind == "executive":
            common.update({
                "summary": "Investigation is based on bounded persisted security metadata.",
                "key_findings": list(investigation.get("observed_facts", []))[:8],
                "risk_statement": "Root cause remains unconfirmed; missing telemetry is not evidence of absence.",
                "recommended_next_step": "Validate evidence gaps and obtain analyst review before response.",
            })
        elif kind == "audit":
            common.update({
                "workflow": list(investigation.get("workflow", [])),
                "related_incident_ids": list(investigation.get("related_incident_ids", []))[:250],
                "evidence_refs": list(investigation.get("evidence_refs", []))[:50],
                "limitations": list(investigation.get("limitations", []))[:20],
            })
        else:
            common.update({
                "observed_facts": list(investigation.get("observed_facts", []))[:30],
                "timeline": list(investigation.get("timeline", []))[:250],
                "hypotheses": list(investigation.get("hypotheses", []))[:20],
                "root_cause_candidates": list(investigation.get("root_cause_candidates", []))[:20],
                "limitations": list(investigation.get("limitations", []))[:20],
            })
        return common
