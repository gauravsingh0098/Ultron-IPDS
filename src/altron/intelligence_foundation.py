"""Shared evidence, confidence, critique, learning-review and SOC graph primitives.

All records are metadata-only and bounded. The graph is contextual, not an
attribution engine. Analyst-reviewed outcomes can suggest offline tuning work;
they never change detection policy or train/deploy a model automatically.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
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
    NODE_TYPES = {"incident", "indicator", "category", "correlation", "evidence",
                  "reviewed_case", "asset", "identity", "technique"}
    SAFE_PROPERTIES = {"severity", "status", "category", "kind", "source", "verdict",
                       "sha256", "confidence_band", "first_seen", "last_seen", "tags",
                       "asset_kind", "identity_type", "technique_id", "criticality"}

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
        safe_properties = self._properties(properties)
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT properties_json FROM graph_nodes WHERE node_id=?", (node_id,)
            ).fetchone()
            if existing:
                try:
                    merged = json.loads(existing["properties_json"])
                except (TypeError, ValueError):
                    merged = {}
                merged.update(safe_properties)
                safe_properties = merged
            self._conn.execute("""
                INSERT INTO graph_nodes(node_id,node_type,label,properties_json,first_seen,last_seen)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(node_id) DO UPDATE SET
                    label=excluded.label, properties_json=excluded.properties_json,
                    last_seen=excluded.last_seen
            """, (node_id, node_type, _clean(label, 180), json.dumps(safe_properties),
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
        incident_properties = {
            key: incident[key] for key in ("severity", "status", "category")
            if key in incident and incident[key] is not None
        }
        incident_node = self._node("incident", incident_id, incident_id, incident_properties)
        linked = 0
        source_ip = _clean(incident.get("source_ip"), 64).strip()
        if source_ip and source_ip != "unknown":
            try:
                source_ip = str(ipaddress.ip_address(source_ip))
            except ValueError:
                source_ip = ""
            if source_ip:
                indicator = self._node("indicator", source_ip, source_ip, {"kind": "ip"})
                self._edge(incident_node, indicator, "observed_source", "incident_metadata")
                linked += 1

        asset = incident.get("asset")
        if isinstance(asset, dict):
            asset_id = _clean(asset.get("id") or asset.get("asset_id"), 120).strip()
            if asset_id:
                asset_node = self._node("asset", asset_id, "Asset " + hashlib.sha256(asset_id.encode()).hexdigest()[:10], {
                    "asset_kind": asset.get("kind", "host"),
                    "criticality": asset.get("criticality", ""),
                })
                self._edge(incident_node, asset_node, "affects_asset", "trusted_asset_metadata")
                linked += 1

        identity = incident.get("identity")
        if isinstance(identity, dict):
            identity_id = _clean(identity.get("id") or identity.get("identity_id"), 120).strip()
            if identity_id:
                identity_node = self._node("identity", identity_id, "Identity " + hashlib.sha256(identity_id.encode()).hexdigest()[:10], {
                    "identity_type": identity.get("kind", "user"),
                })
                self._edge(incident_node, identity_node, "involves_identity", "trusted_identity_metadata")
                linked += 1

        techniques = incident.get("mitre_techniques", [])
        if isinstance(techniques, list):
            for raw_technique in techniques[:12]:
                if isinstance(raw_technique, dict):
                    technique_id = _clean(raw_technique.get("id"), 16).upper()
                    technique_label = technique_id
                else:
                    technique_id = _clean(raw_technique, 16).upper()
                    technique_label = technique_id
                if not re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", technique_id):
                    continue
                technique_node = self._node("technique", technique_id, technique_label, {
                    "technique_id": technique_id,
                })
                self._edge(incident_node, technique_node, "mapped_to_technique",
                           "explicit_detection_mapping")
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


class EvidenceReferenceStore:
    """Append-only metadata pointers attached explicitly by an operator."""
    SCHEMA_VERSION = 1
    MAX_PER_INCIDENT = 50
    MAX_RECORDS = 100000
    RETENTION_SECONDS = 365 * 24 * 60 * 60

    def __init__(self, path="logs/ultron_evidence_references.sqlite3", clock=time.time):
        self.path, self.clock = str(path), clock
        self._lock = RLock()
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        try:
            check_schema_version(self._conn, self.SCHEMA_VERSION, "evidence reference store")
            with self._conn:
                self._conn.execute("""
                    CREATE TABLE IF NOT EXISTS incident_evidence_refs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        incident_id TEXT NOT NULL, reference_id TEXT NOT NULL,
                        reference_json TEXT NOT NULL, actor TEXT NOT NULL,
                        created_at REAL NOT NULL, UNIQUE(incident_id, reference_id)
                    )
                """)
                self._conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_incident_evidence_time
                    ON incident_evidence_refs(incident_id, created_at DESC)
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

    def attach(self, incident_id, reference, actor):
        incident_id, actor = _clean(incident_id, 80).strip(), _clean(actor, 80).strip()
        normalized = normalize_evidence_reference(reference)
        if not incident_id or not actor:
            raise ValueError("Incident ID and operator identity are required.")
        now = float(self.clock())
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM incident_evidence_refs WHERE created_at < ?",
                               (now - self.RETENTION_SECONDS,))
            exists = self._conn.execute(
                "SELECT id FROM incident_evidence_refs WHERE incident_id=? AND reference_id=?",
                (incident_id, normalized["id"])).fetchone()
            if exists:
                rows = self.get_for_incident(incident_id)
                return next(item for item in rows if item["reference"]["id"] == normalized["id"])
            count = self._conn.execute(
                "SELECT COUNT(*) FROM incident_evidence_refs WHERE incident_id=?",
                (incident_id,)).fetchone()[0]
            if count >= self.MAX_PER_INCIDENT:
                raise ValueError("Incident evidence-reference limit reached.")
            total = self._conn.execute("SELECT COUNT(*) FROM incident_evidence_refs").fetchone()[0]
            if total >= self.MAX_RECORDS:
                self._conn.execute("""
                    DELETE FROM incident_evidence_refs WHERE id IN (
                        SELECT id FROM incident_evidence_refs ORDER BY created_at ASC,id ASC LIMIT ?
                    )
                """, (max(1, total - self.MAX_RECORDS + 1),))
            self._conn.execute("""
                INSERT INTO incident_evidence_refs
                    (incident_id,reference_id,reference_json,actor,created_at)
                VALUES (?,?,?,?,?)
            """, (incident_id, normalized["id"], json.dumps(normalized), actor, now))
        return {"incident_id": incident_id, "reference": normalized, "actor": actor,
                "created_at": now, "authority": "operator_attached_metadata_only"}

    def get_for_incident(self, incident_id, limit=50):
        limit = max(1, min(self.MAX_PER_INCIDENT, int(limit)))
        with self._lock:
            rows = self._conn.execute("""
                SELECT reference_json,actor,created_at FROM incident_evidence_refs
                WHERE incident_id=? ORDER BY created_at DESC,id DESC LIMIT ?
            """, (_clean(incident_id, 80), limit)).fetchall()
        return [{"reference": json.loads(row["reference_json"]), "actor": row["actor"],
                 "created_at": float(row["created_at"]),
                 "authority": "operator_attached_metadata_only"} for row in rows]

    def status(self):
        with self._lock:
            row = self._conn.execute("""
                SELECT COUNT(*) AS refs,COUNT(DISTINCT incident_id) AS incidents
                FROM incident_evidence_refs
            """).fetchone()
        return {"available": True, "references": int(row["refs"]),
                "incidents_with_references": int(row["incidents"]),
                "maximum_per_incident": self.MAX_PER_INCIDENT, "retention_days": 365}

    def close(self):
        with self._lock:
            self._conn.close()


class LearningProposalStore:
    """Versioned, reviewable offline proposals; approval never deploys a change."""
    SCHEMA_VERSION = 1
    MAX_PROPOSALS = 2000

    def __init__(self, path="logs/ultron_learning_proposals.sqlite3", clock=time.time):
        self.path, self.clock = str(path), clock
        self._lock = RLock()
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, timeout=5, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA journal_mode=WAL")
        try:
            check_schema_version(self._conn, self.SCHEMA_VERSION, "learning proposal store")
            with self._conn:
                self._conn.execute("""
                    CREATE TABLE IF NOT EXISTS learning_proposals (
                        id TEXT PRIMARY KEY, proposal_key TEXT NOT NULL, version INTEGER NOT NULL,
                        payload_json TEXT NOT NULL, status TEXT NOT NULL, reviewer TEXT,
                        rationale TEXT, evaluation_json TEXT, created_at REAL NOT NULL,
                        updated_at REAL NOT NULL, UNIQUE(proposal_key,version)
                    )
                """)
                self._conn.execute("""
                    CREATE INDEX IF NOT EXISTS idx_learning_proposals_status_time
                    ON learning_proposals(status,updated_at DESC)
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
    def _key(proposal):
        tag = _clean(proposal.get("tag"), 40).strip().lower()
        if not tag:
            raise ValueError("Learning proposal tag is required.")
        return hashlib.sha256(("review-tag:" + tag).encode()).hexdigest()

    def save_candidates(self, proposals):
        if not isinstance(proposals, list):
            raise ValueError("Learning proposals must be a list.")
        saved, now = [], float(self.clock())
        with self._lock, self._conn:
            for proposal in proposals[:20]:
                if not isinstance(proposal, dict):
                    continue
                key = self._key(proposal)
                latest = self._conn.execute(
                    "SELECT version,payload_json FROM learning_proposals WHERE proposal_key=? "
                    "ORDER BY version DESC LIMIT 1", (key,)).fetchone()
                payload = json.dumps(proposal, sort_keys=True, separators=(",", ":"))
                if latest and latest["payload_json"] == payload:
                    row = self._conn.execute(
                        "SELECT * FROM learning_proposals WHERE proposal_key=? AND version=?",
                        (key, latest["version"])).fetchone()
                    saved.append(self._decode(row))
                    continue
                version = int(latest["version"]) + 1 if latest else 1
                proposal_id = hashlib.sha256(f"{key}:{version}".encode()).hexdigest()[:32]
                self._conn.execute("""
                    INSERT INTO learning_proposals
                    (id,proposal_key,version,payload_json,status,reviewer,rationale,
                     evaluation_json,created_at,updated_at)
                    VALUES(?,?,?,?, 'proposed',NULL,NULL,NULL,?,?)
                """, (proposal_id, key, version, payload, now, now))
                saved.append(self._decode(self._conn.execute(
                    "SELECT * FROM learning_proposals WHERE id=?", (proposal_id,)).fetchone()))
            count = self._conn.execute("SELECT COUNT(*) FROM learning_proposals").fetchone()[0]
            if count > self.MAX_PROPOSALS:
                self._conn.execute("""
                    DELETE FROM learning_proposals WHERE id IN (
                        SELECT id FROM learning_proposals ORDER BY updated_at ASC LIMIT ?)
                """, (count - self.MAX_PROPOSALS,))
        return saved

    @staticmethod
    def _decode(row):
        return {"id": row["id"], "version": int(row["version"]),
                "proposal": json.loads(row["payload_json"]), "status": row["status"],
                "reviewer": row["reviewer"], "rationale": row["rationale"],
                "evaluation": json.loads(row["evaluation_json"]) if row["evaluation_json"] else None,
                "created_at": float(row["created_at"]), "updated_at": float(row["updated_at"]),
                "authority": "offline_review_only_no_policy_change"}

    def list(self, limit=50, status=None):
        limit = max(1, min(100, int(limit)))
        if status is not None and status not in {"proposed","approved","rejected","rolled_back"}:
            raise ValueError("Unsupported learning proposal status.")
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM learning_proposals WHERE status=? ORDER BY updated_at DESC LIMIT ?",
                    (status, limit)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM learning_proposals ORDER BY updated_at DESC LIMIT ?",
                    (limit,)).fetchall()
        return {"proposals": [self._decode(row) for row in rows], "count": len(rows),
                "automatic_changes": False, "authority": "offline_review_only_no_policy_change"}

    def review(self, proposal_id, decision, reviewer, rationale):
        decision, reviewer = str(decision or "").lower(), _clean(reviewer, 80).strip()
        rationale = _clean(rationale, 500).strip()
        if decision not in {"approved","rejected"} or not reviewer or not rationale:
            raise ValueError("A valid decision, reviewer and rationale are required.")
        with self._lock, self._conn:
            row = self._conn.execute("SELECT status FROM learning_proposals WHERE id=?",
                                     (_clean(proposal_id,64),)).fetchone()
            if not row:
                raise KeyError("Unknown learning proposal.")
            if row["status"] != "proposed":
                raise ValueError("Only proposed candidates can be reviewed.")
            self._conn.execute("""
                UPDATE learning_proposals SET status=?,reviewer=?,rationale=?,updated_at=? WHERE id=?
            """, (decision, reviewer, rationale, float(self.clock()), _clean(proposal_id,64)))
        return self.get(proposal_id)

    def record_evaluation(self, proposal_id, dataset_id, sample_count, precision,
                          recall, f1, evaluator, summary):
        dataset_id, evaluator = _clean(dataset_id,120).strip(), _clean(evaluator,80).strip()
        summary = _clean(summary,500).strip()
        try:
            if isinstance(sample_count, bool):
                raise ValueError("Boolean sample count is invalid.")
            numeric_count = float(sample_count)
            if not math.isfinite(numeric_count) or not numeric_count.is_integer():
                raise ValueError("Sample count must be a finite integer.")
            sample_count = int(numeric_count)
            metrics = {key: float(value) for key,value in
                       {"precision":precision,"recall":recall,"f1":f1}.items()}
        except (TypeError,ValueError,OverflowError):
            raise ValueError("Evaluation sample count and metrics must be numeric.") from None
        if not dataset_id or not evaluator or not summary or not 1 <= sample_count <= 1000000:
            raise ValueError("Evaluation requires a dataset, evaluator, summary and bounded sample count.")
        if any(not math.isfinite(value) or not (0.0 <= value <= 1.0)
               for value in metrics.values()):
            raise ValueError("Evaluation metrics must be finite values between 0 and 1.")
        evaluation = {"dataset_id":dataset_id,"sample_count":sample_count,**metrics,
                      "evaluator":evaluator,"summary":summary,"recorded_at":float(self.clock()),
                      "authority":"operator_reported_offline_evaluation_only"}
        with self._lock, self._conn:
            row = self._conn.execute("SELECT status FROM learning_proposals WHERE id=?",
                                     (_clean(proposal_id,64),)).fetchone()
            if not row:
                raise KeyError("Unknown learning proposal.")
            if row["status"] not in {"proposed","approved"}:
                raise ValueError("Evaluation is unavailable for this proposal state.")
            self._conn.execute("UPDATE learning_proposals SET evaluation_json=?,updated_at=? WHERE id=?",
                               (json.dumps(evaluation),float(self.clock()),_clean(proposal_id,64)))
        return self.get(proposal_id)

    def rollback(self, proposal_id, reviewer, rationale):
        reviewer, rationale = _clean(reviewer,80).strip(), _clean(rationale,500).strip()
        if not reviewer or not rationale:
            raise ValueError("Rollback reviewer and rationale are required.")
        with self._lock, self._conn:
            row = self._conn.execute("SELECT status FROM learning_proposals WHERE id=?",
                                     (_clean(proposal_id,64),)).fetchone()
            if not row:
                raise KeyError("Unknown learning proposal.")
            if row["status"] != "approved":
                raise ValueError("Only an approved proposal can be rolled back.")
            self._conn.execute("""
                UPDATE learning_proposals SET status='rolled_back',reviewer=?,rationale=?,updated_at=?
                WHERE id=?
            """, (reviewer,rationale,float(self.clock()),_clean(proposal_id,64)))
        return self.get(proposal_id)

    def get(self, proposal_id):
        with self._lock:
            row = self._conn.execute("SELECT * FROM learning_proposals WHERE id=?",
                                     (_clean(proposal_id,64),)).fetchone()
        return self._decode(row) if row else None

    def status(self):
        with self._lock:
            rows = self._conn.execute(
                "SELECT status,COUNT(*) AS count FROM learning_proposals GROUP BY status").fetchall()
        return {"available":True,"versions":sum(int(row["count"]) for row in rows),
                "by_status":{row["status"]:int(row["count"]) for row in rows},
                "automatic_changes":False}

    def close(self):
        with self._lock:
            self._conn.close()
