"""Shared evidence, confidence, critique, learning-review and SOC graph primitives.

All records are metadata-only and bounded. The graph is contextual, not an
attribution engine. Analyst-reviewed outcomes can suggest offline tuning work;
they never change detection policy or train/deploy a model automatically.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any

from .sqlite_safety import check_schema_version, set_schema_version


def _clean(value: Any, limit: int = 180) -> str:
    text = "".join(ch for ch in str(value or "") if ch.isprintable())
    text = re.sub(r"(?i)(authorization\s*[:=]\s*(?:basic|bearer)\s+)[^\s,;]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)(password|passwd|pwd|token|api[_-]?key|secret)\s*[:=]\s*[^&\s,;]+", r"\1=[REDACTED]", text)
    return text[:limit]


def normalize_evidence_reference(value: Any) -> dict:
    """Normalize a metadata-only evidence pointer; never accepts evidence content."""
    if not isinstance(value, dict):
        raise ValueError("Evidence reference must be an object.")
    ref_id = _clean(value.get("id") or value.get("reference_id"), 160).strip()
    source = _clean(value.get("source") or value.get("source_type") or "unspecified", 80).strip()
    kind = _clean(value.get("kind") or value.get("type") or "artifact", 40).strip().lower()
    if not ref_id:
        raise ValueError("Evidence reference requires a stable ID.")
    raw_digest = str(value.get("sha256") or "").strip().lower()
    if raw_digest and not re.fullmatch(r"[a-f0-9]{64}", raw_digest):
        raise ValueError("Evidence SHA-256 must contain exactly 64 hexadecimal characters.")
    digest = raw_digest
    collected_at = _clean(value.get("collected_at") or value.get("timestamp"), 40)
    if collected_at:
        try:
            datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Evidence collection timestamp must be ISO-8601.") from exc
    return {
        "id": ref_id,
        "kind": kind,
        "source": source,
        "collected_at": collected_at,
        "sha256": digest,
        "description": _clean(value.get("description"), 240),
        "integrity": "sha256_recorded" if digest else "not_verified",
        "content_included": False,
    }


def assess_evidence_confidence(references: Any) -> dict:
    """Assess evidence coverage/integrity, not the probability an incident is malicious."""
    refs = []
    if isinstance(references, list):
        for value in references[:50]:
            try:
                refs.append(normalize_evidence_reference(value))
            except ValueError:
                continue
    sources = {item["source"].lower() for item in refs if item["source"] != "unspecified"}
    hashed = sum(bool(item["sha256"]) for item in refs)
    if not refs:
        band = "low"
        rationale = ["No structured evidence references are attached."]
    elif len(sources) >= 3 and hashed >= 2:
        band = "strong_coverage"
        rationale = ["At least three distinct source labels are represented.",
                     "At least two evidence references include SHA-256 integrity metadata."]
    elif len(sources) >= 2 or hashed:
        band = "partial_coverage"
        rationale = ["Some independent-source or integrity metadata is present.",
                     "Source independence and collection authenticity still require validation."]
    else:
        band = "limited_coverage"
        rationale = ["Evidence references exist, but independent-source and integrity coverage is limited."]
    return {
        "band": band,
        "reference_count": len(refs),
        "distinct_source_labels": len(sources),
        "sha256_references": hashed,
        "rationale": rationale,
        "meaning": "Evidence coverage/integrity only; not a calibrated attack probability or proof of attribution.",
    }


def critique_investigation(result: Any) -> dict:
    """Run a deterministic independent quality check over an investigation summary."""
    if not isinstance(result, dict):
        raise ValueError("Investigation result must be an object.")
    facts = result.get("observed_facts") if isinstance(result.get("observed_facts"), list) else []
    hypotheses = result.get("hypotheses") if isinstance(result.get("hypotheses"), list) else []
    refs = result.get("evidence_refs") if isinstance(result.get("evidence_refs"), list) else []
    gaps = result.get("evidence_gaps") if isinstance(result.get("evidence_gaps"), list) else []
    assessment = assess_evidence_confidence(refs)
    findings = []
    if not refs:
        findings.append({"code": "no_linked_evidence", "severity": "high",
                         "message": "The investigation contains facts but no linked evidence references."})
    if hypotheses and not refs:
        findings.append({"code": "hypotheses_not_evidence_linked", "severity": "high",
                         "message": "Hypotheses are not linked to supporting evidence references."})
    if not facts:
        findings.append({"code": "no_observed_facts", "severity": "medium",
                         "message": "No structured observed facts were supplied."})
    if not gaps:
        findings.append({"code": "evidence_gaps_not_declared", "severity": "medium",
                         "message": "The investigation does not explicitly declare evidence gaps."})
    if result.get("confidence", 0) and assessment["band"] in {"low", "limited_coverage"}:
        findings.append({"code": "confidence_needs_review", "severity": "medium",
                         "message": "Confidence should be reviewed because linked evidence coverage is limited."})
    return {
        "reviewer": "deterministic_quality_checks",
        "findings": findings,
        "finding_count": len(findings),
        "evidence_assessment": assessment,
        "conclusion": "review_required" if findings else "no_structural_issue_detected",
        "limitations": ["This critique checks structure and evidence linkage, not factual truth.",
                        "A clean critique does not validate attribution or establish malicious intent."],
        "authority": "advisory_only",
    }


class KnowledgeGraphStore:
    """Bounded SQLite graph for incidents, indicators, evidence and reviewed cases."""

    SCHEMA_VERSION = 1
    MAX_NODES = 50000
    MAX_EDGES = 100000
    NODE_TYPES = {"incident", "indicator", "category", "correlation", "evidence", "reviewed_case"}
    SAFE_PROPERTIES = {"severity", "status", "category", "kind", "source", "verdict",
                       "sha256", "confidence_band", "first_seen", "last_seen", "tags"}

    def __init__(self, path: str = "logs/ultron_knowledge_graph.sqlite3", clock=time.time):
        self.path = str(path)
        self.clock = clock
        self._lock = RLock()
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        try:
            check_schema_version(self._conn, self.SCHEMA_VERSION, "knowledge graph store")
            with self._conn:
                self._conn.executescript("""
                    CREATE TABLE IF NOT EXISTS graph_nodes (
                        node_id TEXT PRIMARY KEY, node_type TEXT NOT NULL,
                        label TEXT NOT NULL, properties_json TEXT NOT NULL,
                        first_seen REAL NOT NULL, last_seen REAL NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_graph_nodes_type_time
                        ON graph_nodes(node_type, last_seen DESC);
                    CREATE TABLE IF NOT EXISTS graph_edges (
                        edge_id TEXT PRIMARY KEY, source_id TEXT NOT NULL,
                        target_id TEXT NOT NULL, relation TEXT NOT NULL,
                        provenance_json TEXT NOT NULL, created_at REAL NOT NULL,
                        UNIQUE(source_id, target_id, relation)
                    );
                    CREATE INDEX IF NOT EXISTS idx_graph_edges_source ON graph_edges(source_id);
                    CREATE INDEX IF NOT EXISTS idx_graph_edges_target ON graph_edges(target_id);
                """)
                set_schema_version(self._conn, self.SCHEMA_VERSION)
        except Exception:
            self._conn.close()
            raise
        if os.name == "posix" and self.path != ":memory:":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    @staticmethod
    def _identity(node_type: str, value: str) -> str:
        return hashlib.sha256((node_type + ":" + value.casefold()).encode("utf-8")).hexdigest()

    def _properties(self, value: Any) -> dict:
        if not isinstance(value, dict):
            return {}
        safe = {}
        for key, item in list(value.items())[:20]:
            key = str(key)
            if key not in self.SAFE_PROPERTIES:
                continue
            if isinstance(item, list):
                safe[key] = [_clean(entry, 48) for entry in item[:12]]
            elif isinstance(item, (str, int, float, bool)) or item is None:
                safe[key] = _clean(item, 180) if isinstance(item, str) else item
        return safe

    def _node(self, node_type: str, value: Any, label: Any, properties=None) -> str:
        if node_type not in self.NODE_TYPES:
            raise ValueError("Unsupported knowledge-graph node type.")
        key = _clean(value, 180).strip()
        if not key:
            raise ValueError("Knowledge-graph node identity is required.")
        node_id = self._identity(node_type, key)
        now = float(self.clock())
        with self._lock, self._conn:
            self._conn.execute("""
                INSERT INTO graph_nodes(node_id,node_type,label,properties_json,first_seen,last_seen)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(node_id) DO UPDATE SET
                    label=excluded.label, properties_json=excluded.properties_json,
                    last_seen=excluded.last_seen
            """, (node_id, node_type, _clean(label, 180), json.dumps(self._properties(properties)),
                  now, now))
        return node_id

    def _edge(self, source_id: str, target_id: str, relation: str, provenance: str) -> None:
        relation = _clean(relation, 48).lower()
        edge_id = hashlib.sha256(f"{source_id}:{target_id}:{relation}".encode()).hexdigest()
        with self._lock, self._conn:
            self._conn.execute("""
                INSERT OR IGNORE INTO graph_edges
                    (edge_id,source_id,target_id,relation,provenance_json,created_at)
                VALUES(?,?,?,?,?,?)
            """, (edge_id, source_id, target_id, relation,
                  json.dumps({"source": _clean(provenance, 80), "authority": "context_only"}),
                  float(self.clock())))

    def ingest_incident(self, incident: dict) -> dict:
        if not isinstance(incident, dict):
            raise ValueError("Incident must be an object.")
        incident_id = _clean(incident.get("id"), 80).strip()
        if not incident_id:
            raise ValueError("Incident ID is required.")
        incident_node = self._node("incident", incident_id, incident_id, {
            "severity": incident.get("severity", "INFO"),
            "status": incident.get("status", "open"),
            "category": incident.get("category", ""),
        })
        linked = 0
        source_ip = _clean(incident.get("source_ip"), 64).strip()
        if source_ip and source_ip != "unknown":
            indicator = self._node("indicator", source_ip, source_ip, {"kind": "ip"})
            self._edge(incident_node, indicator, "observed_source", "incident_metadata")
            linked += 1
        category = _clean(incident.get("category"), 80).strip()
        if category:
            category_node = self._node("category", category, category, {"category": category})
            self._edge(incident_node, category_node, "classified_as", "detection_metadata")
            linked += 1
        correlation = incident.get("correlation")
        if isinstance(correlation, dict) and correlation.get("correlation_id"):
            correlation_id = _clean(correlation["correlation_id"], 100)
            categories = correlation.get("categories", [])
            if not isinstance(categories, list):
                categories = []
            corr_node = self._node("correlation", correlation_id, correlation_id, {
                "confidence_band": "advisory",
                "category": ",".join(_clean(value, 40) for value in categories[:6])
            })
            self._edge(incident_node, corr_node, "member_of", "deterministic_correlation")
            linked += 1
        refs = incident.get("evidence_refs")
        if isinstance(refs, list):
            for raw in refs[:20]:
                try:
                    ref = normalize_evidence_reference(raw)
                except ValueError:
                    continue
                evidence_node = self._node("evidence", ref["id"], ref["id"], {
                    "kind": ref["kind"], "source": ref["source"], "sha256": ref["sha256"]})
                self._edge(incident_node, evidence_node, "supported_by_reference", "incident_evidence_pointer")
                linked += 1
        self._prune()
        return {"incident_node": incident_node, "linked_relationships": linked,
                "authority": "context_only"}

    def add_reviewed_outcome(self, record: dict) -> None:
        if not isinstance(record, dict) or not record.get("id") or not record.get("incident_id"):
            raise ValueError("Reviewed case record is incomplete.")
        case_id = str(record["id"])
        case_node = self._node("reviewed_case", case_id, "Reviewed case " + case_id, {
            "verdict": record.get("verdict", "undetermined"),
            "tags": record.get("tags", []),
        })
        incident_key = _clean(record["incident_id"], 80).strip()
        with self._lock:
            existing = self._conn.execute(
                "SELECT node_id FROM graph_nodes WHERE node_type='incident' AND node_id=?",
                (self._identity("incident", incident_key),),
            ).fetchone()
        incident_node = (existing["node_id"] if existing else
                         self._node("incident", incident_key, incident_key))
        self._edge(incident_node, case_node, "has_analyst_review", "explicit_analyst_review")
        self._prune()

    def _prune(self) -> None:
        with self._lock, self._conn:
            node_count = self._conn.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0]
            if node_count > self.MAX_NODES:
                excess = node_count - self.MAX_NODES
                self._conn.execute("DELETE FROM graph_edges WHERE source_id IN (SELECT node_id FROM graph_nodes ORDER BY last_seen ASC LIMIT ?)", (excess,))
                self._conn.execute("DELETE FROM graph_edges WHERE target_id NOT IN (SELECT node_id FROM graph_nodes)")
                self._conn.execute("DELETE FROM graph_nodes WHERE node_id IN (SELECT node_id FROM graph_nodes ORDER BY last_seen ASC LIMIT ?)", (excess,))
            edge_count = self._conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0]
            if edge_count > self.MAX_EDGES:
                self._conn.execute("DELETE FROM graph_edges WHERE edge_id IN (SELECT edge_id FROM graph_edges ORDER BY created_at ASC LIMIT ?)", (edge_count - self.MAX_EDGES,))

    def snapshot(self, limit: int = 100) -> dict:
        limit = max(1, min(200, int(limit)))
        with self._lock:
            nodes = self._conn.execute(
                "SELECT node_id,node_type,label,properties_json,first_seen,last_seen FROM graph_nodes ORDER BY last_seen DESC LIMIT ?",
                (limit,)).fetchall()
            edges = self._conn.execute(
                "SELECT edge_id,source_id,target_id,relation,provenance_json,created_at FROM graph_edges ORDER BY created_at DESC LIMIT ?",
                (limit * 2,)).fetchall()
            counts = {row["node_type"]: row["count"] for row in self._conn.execute(
                "SELECT node_type,COUNT(*) AS count FROM graph_nodes GROUP BY node_type").fetchall()}
            edge_count = int(self._conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0])
        return {
            "nodes": [{"id": row["node_id"], "type": row["node_type"], "label": row["label"],
                       "properties": json.loads(row["properties_json"]),
                       "first_seen": row["first_seen"], "last_seen": row["last_seen"]} for row in nodes],
            "edges": [{"id": row["edge_id"], "source": row["source_id"], "target": row["target_id"],
                       "relation": row["relation"], "provenance": json.loads(row["provenance_json"]),
                       "created_at": row["created_at"]} for row in edges],
            "node_count": sum(counts.values()), "edge_count": edge_count,
            "node_counts": counts, "returned_nodes": len(nodes), "returned_edges": len(edges),
            "truncated": sum(counts.values()) > len(nodes) or edge_count > len(edges),
            "authority": "context_only_not_attribution",
        }

    def status(self) -> dict:
        with self._lock:
            nodes = int(self._conn.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0])
            edges = int(self._conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0])
        return {"available": True, "node_count": nodes, "edge_count": edges,
                "maximum_nodes": self.MAX_NODES, "maximum_edges": self.MAX_EDGES,
                "authority": "context_only_not_attribution"}

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def build_learning_proposals(case_memory, minimum_samples: int = 5) -> dict:
    """Generate review-only tuning candidates from analyst-reviewed cases."""
    minimum_samples = max(5, min(50, int(minimum_samples)))
    reviewed = case_memory.search(limit=50).get("records", [])
    buckets: dict[str, list[dict]] = {}
    for record in reviewed:
        for tag in record.get("tags", [])[:12]:
            buckets.setdefault(_clean(tag, 40).lower(), []).append(record)
    proposals = []
    for tag, records in buckets.items():
        unique_incidents = {item.get("incident_id") for item in records}
        if len(records) < minimum_samples or len(unique_incidents) < 3:
            continue
        verdicts = {}
        for item in records:
            verdict = item.get("verdict", "undetermined")
            verdicts[verdict] = verdicts.get(verdict, 0) + 1
        dominant, count = max(verdicts.items(), key=lambda pair: pair[1])
        if count / len(records) < 0.8:
            continue
        direction = "review_false_positive_handling" if dominant in {"false_positive", "benign"} else "review_detection_coverage"
        proposals.append({"tag": tag, "sample_count": len(records),
                          "distinct_incidents": len(unique_incidents),
                          "verdict_distribution": verdicts, "dominant_reviewed_verdict": dominant,
                          "suggested_review": direction, "status": "candidate_requires_human_review"})
    proposals.sort(key=lambda item: (-item["sample_count"], item["tag"]))
    return {"proposals": proposals[:20], "reviewed_records_considered": len(reviewed),
            "minimum_samples": minimum_samples, "automatic_changes": False,
            "authority": "analyst_reviewed_context_only",
            "warning": "Suggestions are offline candidates; no model training, rule update or policy change occurs."}
