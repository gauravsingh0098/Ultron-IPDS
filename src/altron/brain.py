"""ULTRON defensive reasoning, response governance and audit."""
from __future__ import annotations
import ipaddress, json, math, os, uuid
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

from .incident_store import IncidentStore
from .network_policy import is_protected_address, is_public_unicast_address
from .correlation import CorrelationEngine
from .correlation_store import CorrelationStore
from .investigation_engine import InvestigationEngine
from .detection_intelligence import DetectionIntelligence
from .case_memory import CaseMemoryStore
from .intelligence_foundation import (
    EvidenceReferenceStore, KnowledgeGraphStore, LearningProposalStore,
    assess_evidence_confidence, build_learning_proposals,
    critique_investigation as critique_investigation_result,
    normalize_evidence_reference,
)

def utc():
    return datetime.now(timezone.utc).isoformat()

class AltronPolicy:
    DEFAULT_PROTECTED = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]
    REVERSIBLE = {"MONITOR", "RATE_LIMIT", "TEMP_BLOCK", "PARTIAL_ISOLATION"}
    APPROVAL_REQUIRED = {"FULL_ISOLATION", "EMERGENCY_LOCKDOWN", "PROCESS_TERMINATION", "CREDENTIAL_ROTATION", "DATABASE_READ_ONLY", "BACKUP_RESTORE"}

    def __init__(self, path="config/altron_policy.json"):
        self.path = Path(path)
        self._lock = RLock()
        self._data = {"enabled": False, "automation_level": "assisted",
            "auto_actions": ["MONITOR", "RATE_LIMIT", "TEMP_BLOCK"],
            "protected_ips": list(self.DEFAULT_PROTECTED), "redteam_scope": [],
            "honeypot_enabled": False, "honeypot_bind": "127.0.0.1",
            "honeypot_ports": [2222, 8081]}
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(saved, dict): self.update(saved, persist=False)
        except (OSError, ValueError, TypeError):
            self.save()

    def get(self):
        with self._lock: return json.loads(json.dumps(self._data))

    def update(self, incoming, persist=True):
        if not isinstance(incoming, dict): raise ValueError("Policy update must be an object.")
        with self._lock:
            if isinstance(incoming.get("enabled"), bool): self._data["enabled"] = incoming["enabled"]
            if incoming.get("automation_level") in ("manual", "assisted", "autonomous"):
                self._data["automation_level"] = incoming["automation_level"]
            if isinstance(incoming.get("auto_actions"), list):
                self._data["auto_actions"] = sorted({str(x).upper() for x in incoming["auto_actions"] if str(x).upper() in self.REVERSIBLE})
            if isinstance(incoming.get("protected_ips"), list):
                clean = list(self.DEFAULT_PROTECTED)
                for item in incoming["protected_ips"][:100]:
                    try:
                        network = str(ipaddress.ip_network(str(item), strict=False))
                        if network not in clean: clean.append(network)
                    except ValueError: pass
                self._data["protected_ips"] = clean
            if isinstance(incoming.get("redteam_scope"), list):
                self._data["redteam_scope"] = [str(x).strip()[:128] for x in incoming["redteam_scope"][:50] if str(x).strip()]
            if isinstance(incoming.get("honeypot_enabled"), bool): self._data["honeypot_enabled"] = incoming["honeypot_enabled"]
            self._data["honeypot_bind"] = "127.0.0.1"
            if isinstance(incoming.get("honeypot_ports"), list):
                self._data["honeypot_ports"] = sorted({p for p in incoming["honeypot_ports"] if isinstance(p, int) and not isinstance(p, bool) and 1024 <= p <= 65535})[:8]
            if persist: self.save()
            return self.get()

    def is_protected_ip(self, value):
        """Return True for protected or invalid addresses (fail closed)."""
        return (
            not is_public_unicast_address(value)
            or is_protected_address(value, self.get().get("protected_ips", []))
        )

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

class AltronBrain:
    def __init__(self, policy=None, audit_path="logs/altron_audit.jsonl",
                 incident_db_path="logs/ultron_incidents.sqlite3", incident_store=None,
                 correlation_engine=None, correlation_store=None,
                 correlation_store_path=None, case_memory_store=None,
                 case_memory_path=None, knowledge_graph_store=None,
                 knowledge_graph_path=None, evidence_reference_store=None,
                 evidence_reference_path=None, learning_proposal_store=None,
                 learning_proposal_path=None):
        self.policy = policy or AltronPolicy()
        self.audit_path = Path(audit_path)
        self.store = incident_store or IncidentStore(incident_db_path)
        if correlation_engine is not None:
            self.correlator = correlation_engine
        else:
            if correlation_store is None:
                store_path = correlation_store_path
                if store_path is None and str(incident_db_path) != ":memory:":
                    store_path = str(Path(incident_db_path).expanduser().with_name(
                        "ultron_correlation.sqlite3"
                    ))
                if store_path is not None:
                    correlation_store = CorrelationStore(store_path)
            self.correlator = CorrelationEngine(store=correlation_store)
        if case_memory_store is not None:
            self.case_memory = case_memory_store
        else:
            if case_memory_path is None:
                case_memory_path = (
                    ":memory:" if str(incident_db_path) == ":memory:" else
                    str(Path(incident_db_path).expanduser().with_name("ultron_case_memory.sqlite3"))
                )
            self.case_memory = CaseMemoryStore(case_memory_path)
        if knowledge_graph_store is not None:
            self.knowledge_graph = knowledge_graph_store
        else:
            if knowledge_graph_path is None:
                knowledge_graph_path = (
                    ":memory:" if str(incident_db_path) == ":memory:" else
                    str(Path(incident_db_path).expanduser().with_name("ultron_knowledge_graph.sqlite3"))
                )
            self.knowledge_graph = KnowledgeGraphStore(knowledge_graph_path)
        if evidence_reference_store is not None:
            self.evidence_references = evidence_reference_store
        else:
            if evidence_reference_path is None:
                evidence_reference_path = (
                    ":memory:" if str(incident_db_path) == ":memory:" else
                    str(Path(incident_db_path).expanduser().with_name("ultron_evidence_references.sqlite3"))
                )
            self.evidence_references = EvidenceReferenceStore(evidence_reference_path)
        if learning_proposal_store is not None:
            self.learning_proposals_store = learning_proposal_store
        else:
            if learning_proposal_path is None:
                learning_proposal_path = (
                    ":memory:" if str(incident_db_path) == ":memory:" else
                    str(Path(incident_db_path).expanduser().with_name("ultron_learning_proposals.sqlite3"))
                )
            self.learning_proposals_store = LearningProposalStore(learning_proposal_path)
        self._lock = RLock()
        self.investigation_engine = InvestigationEngine(
            self.store, self.evidence_references, self.correlator, self.case_memory
        )
        self.detection_intelligence = DetectionIntelligence()

    def _audit(self, event):
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"timestamp": utc(), **event}, ensure_ascii=True) + "\n")

    def ingest_incident(self, telemetry):
        if not isinstance(telemetry, dict): raise ValueError("Telemetry must be an object.")
        source = str(telemetry.get("source_ip") or telemetry.get("src") or "unknown")[:64]
        try: ipaddress.ip_address(source)
        except ValueError: source = "unknown"
        severity = str(telemetry.get("severity", "INFO")).upper()
        if severity not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}: severity = "INFO"
        try:
            score = float(telemetry.get("threat_score", 0))
            if not math.isfinite(score):
                score = 0.0
            score = max(0.0, min(100.0, score))
        except (TypeError, ValueError, OverflowError):
            score = 0.0
        iid = str(telemetry.get("id") or uuid.uuid4())[:80]
        if self.store.get_incident(iid) is not None:
            iid = str(uuid.uuid4())
        category = str(telemetry.get("category", ""))[:80]
        signature = str(telemetry.get("signature") or telemetry.get("msg") or "")[:300]
        correlation = self.correlator.correlate({
            "id": iid, "source_ip": source, "severity": severity,
            "category": category, "signature": signature, "threat_score": score,
        })
        if correlation:
            score = min(100.0, score + correlation["score_bonus"])
            if score >= 85:
                severity = "CRITICAL"
            elif score >= 65 and severity in {"INFO", "LOW", "MEDIUM"}:
                severity = "HIGH"
        evidence_refs = []
        raw_refs = telemetry.get("evidence_refs", [])
        if isinstance(raw_refs, list):
            for raw_ref in raw_refs[:20]:
                try:
                    evidence_refs.append(normalize_evidence_reference(raw_ref))
                except ValueError:
                    continue
        item = {"id": iid, "timestamp": utc(), "source_ip": source, "severity": severity,
            "category": category, "signature": signature,
            "threat_score": score, "status": "open", "decision": None}
        if evidence_refs:
            item["evidence_refs"] = evidence_refs
        for metadata_key in ("asset", "identity", "mitre_techniques"):
            metadata_value = telemetry.get(metadata_key)
            if metadata_key in {"asset", "identity"} and isinstance(metadata_value, dict):
                item[metadata_key] = metadata_value
            elif metadata_key == "mitre_techniques" and isinstance(metadata_value, list):
                item[metadata_key] = metadata_value[:12]
        if correlation:
            item["correlation"] = correlation
        item = self.store.create_incident(item)
        try:
            self.knowledge_graph.ingest_incident(item)
        except Exception as exc:
            self._audit({"event": "knowledge_graph_ingest_failed", "incident_id": iid,
                         "error": str(exc)[:200], "authority": "non_blocking_enrichment"})
        self._audit({"event": "incident_ingested", "incident_id": iid, "source_ip": source,
                     "severity": severity, "threat_score": score,
                     "correlation_id": correlation["correlation_id"] if correlation else None})
        return dict(item)

    def get_incident(self, incident_id):
        """Retrieve one persisted incident by its stable identifier."""
        return self.store.get_incident(incident_id)

    def list_incidents(self, limit=100, offset=0, status=None):
        """Return a bounded, newest-first incident page."""
        return self.store.list_incidents(limit=limit, offset=offset, status=status)

    def plan_response(self, incident):
        score, severity = float(incident.get("threat_score", 0)), incident.get("severity", "INFO")
        action = "TEMP_BLOCK" if severity in ("HIGH", "CRITICAL") or score >= 80 else ("RATE_LIMIT" if score >= 50 else "MONITOR")
        policy = self.policy.get()
        protected = self.policy.is_protected_ip(incident.get("source_ip", ""))
        if protected: action = "HUMAN_REVIEW"
        # A correlation is useful context, but never grants execution authority.
        auto = (policy["enabled"] and policy["automation_level"] == "autonomous"
                and action in policy["auto_actions"] and action in AltronPolicy.REVERSIBLE
                and not protected and not incident.get("correlation"))
        reason = ("Correlated evidence requires analyst validation before response."
                  if incident.get("correlation") else
                  "Proportionate action selected from severity and score; protected assets are excluded.")
        return {"action": action, "execution": "eligible_for_reviewed_adapter" if auto else "recommendation_only",
            "requires_approval": not auto, "reason": reason,
            "rollback": action in {"TEMP_BLOCK", "RATE_LIMIT"}}

    def investigate(self, incident_id, telemetry=None):
        """Run a bounded read-only investigation over persisted normalized context."""
        result = self.investigation_engine.run(incident_id)
        if isinstance(telemetry, dict) and telemetry.get("protocol"):
            result["observed_facts"].append(
                "Protocol metadata supplied by caller: " + str(telemetry["protocol"])[:16] + "."
            )
        # Preserve the established evidence-confidence contract for existing consumers.
        result["evidence_assessment"] = assess_evidence_confidence(result["evidence_refs"])
        result["self_critique"] = critique_investigation_result(result)
        result["response_plan"] = self.plan_response(self.store.get_incident(incident_id))
        self.store.add_investigation(incident_id, result)
        self._audit({
            "event": "investigation_completed", "incident_id": str(incident_id)[:80],
            "related_incident_count": len(result["related_incident_ids"]),
            "evidence_gap_count": len(result["evidence_gaps"]),
            "authority": "read_only_advisory",
        })
        return result

    def threat_hunt(self, query, limit=50):
        """Search a bounded page of persisted normalized incidents; no live queries."""
        result = self.investigation_engine.threat_hunt(query, limit)
        self._audit({
            "event": "threat_hunt_completed", "query": str(query)[:160],
            "match_count": result["match_count"], "authority": "read_only",
        })
        return result

    def investigation_report(self, incident_id, report_type="technical"):
        """Render a typed report from the latest persisted investigation."""
        history = self.store.list_investigations(incident_id)
        if not history:
            latest = self.investigate(incident_id)
        else:
            latest = history[0]
        report = self.investigation_engine.report(latest, report_type)
        self._audit({
            "event": "investigation_report_generated", "incident_id": str(incident_id)[:80],
            "report_type": report["report_type"], "authority": "read_only_advisory",
        })
        return report

    def analyze_telemetry_event(self, event):
        """Analyze one normalized metadata event and persist any advisory findings."""
        result = self.detection_intelligence.analyze(event)
        linked_incidents = []
        for finding in result.get("findings", [])[:10]:
            evidence_refs = []
            event_refs = finding.get("event_refs", [])
            if not event_refs:
                event_refs = [{"event_id": event_id,
                               "observed_at": result["event"]["observed_at"],
                               "source": result["event"].get("source", "unknown")}
                              for event_id in finding.get("event_ids", [])[:20]]
            for event_ref in event_refs[:20]:
                event_id = event_ref.get("event_id", "")
                reference_id = "event-" + uuid.uuid5(
                    uuid.NAMESPACE_URL, str(event_id)
                ).hex
                evidence_refs.append({
                    "id": reference_id,
                    "kind": "normalized_event",
                    "source": str(event_ref.get("source") or "detection_intelligence")[:48],
                    "collected_at": str(event_ref.get("observed_at") or result["event"]["observed_at"])[:64],
                    "description": "Metadata-only normalized telemetry event reference.",
                })
            severity = finding.get("severity", "MEDIUM")
            score = max(0, min(100, int(finding.get("confidence", 50))))
            incident = self.ingest_incident({
                "source_ip": finding.get("source_ip") or "unknown",
                "severity": severity,
                "category": finding.get("rule_id", "behavioural_anomaly"),
                "signature": finding.get("rationale", "Advisory behavioural finding."),
                "threat_score": score,
                "evidence_refs": evidence_refs,
            })
            linked_incidents.append({
                "incident_id": incident["id"],
                "finding_id": finding["finding_id"],
                "rule_id": finding["rule_id"],
            })
        result["linked_incidents"] = linked_incidents
        self._audit({
            "event": "normalized_telemetry_analyzed",
            "event_id": result.get("event", {}).get("event_id"),
            "finding_count": len(result.get("findings", [])),
            "linked_incident_count": len(linked_incidents),
            "authority": "advisory_only_no_response",
        })
        return result

    def analyze_telemetry_batch(self, events):
        """Analyze a bounded batch from an authorized identity/cloud/provider adapter."""
        if not isinstance(events, list) or not events:
            raise ValueError("Provide a non-empty telemetry event list.")
        if len(events) > 100:
            raise ValueError("A telemetry batch is limited to 100 events.")
        results = []
        accepted = 0
        findings = 0
        rejected = 0
        for index, event in enumerate(events):
            try:
                result = self.analyze_telemetry_event(event)
                accepted += int(bool(result.get("accepted")))
                findings += len(result.get("findings", []))
                results.append({"index": index, "result": result})
            except (ValueError, TypeError, KeyError) as exc:
                rejected += 1
                results.append({"index": index, "error": str(exc)[:200]})
        return {
            "accepted": accepted,
            "rejected": rejected,
            "findings": findings,
            "results": results,
            "authority": "advisory_only",
            "source_coverage": self.detection_intelligence.status().get("source_coverage", []),
        }

    def analyze_provider_audit_export(self, provider, export_kind, document):
        """Import a bounded AWS/Entra JSON export into advisory telemetry."""
        from .provider_audit_adapters import ProviderAuditExportAdapter

        adapters = {
            ("aws", "cloudtrail"): ProviderAuditExportAdapter.parse_aws_cloudtrail,
            ("entra", "signins"): ProviderAuditExportAdapter.parse_entra_signins,
            ("entra", "audit"): ProviderAuditExportAdapter.parse_entra_audit,
        }
        key = (str(provider or "").strip().lower(), str(export_kind or "").strip().lower())
        parser = adapters.get(key)
        if parser is None:
            raise ValueError("Supported exports are aws/cloudtrail, entra/signins and entra/audit.")
        imported = parser(document)
        analysis = (
            self.analyze_telemetry_batch(imported["events"])
            if imported["events"] else {
                "accepted": 0, "rejected": 0, "findings": 0, "results": [],
                "authority": "advisory_only",
            }
        )
        return {
            "import": {name: value for name, value in imported.items() if name != "events"},
            "analysis": analysis,
            "authority": "advisory_only",
            "response_actions_performed": False,
        }

    def analyze_sarif_vulnerability_report(
        self, document, *, asset_metadata=None, known_exploited_cves=None
    ):
        """Import a bounded SARIF export and analyze only normalized vulnerability metadata."""
        from .vulnerability_adapters import SarifVulnerabilityAdapter

        imported = SarifVulnerabilityAdapter.parse(
            document,
            asset_metadata=asset_metadata,
            known_exploited_cves=known_exploited_cves,
        )
        analysis = (
            self.analyze_telemetry_batch(imported["events"])
            if imported["events"] else {
                "accepted": 0, "rejected": 0, "findings": 0, "results": [],
                "authority": "advisory_only",
            }
        )
        return {
            "import": {
                key: value for key, value in imported.items() if key != "events"
            },
            "analysis": analysis,
            "authority": "advisory_only",
            "response_actions_performed": False,
        }

    def record_action(self, incident_id, action, status, actor="operator", details=None):
        action = str(action).upper()
        if action in AltronPolicy.APPROVAL_REQUIRED and status != "approved": status = "approval_required"
        if action not in AltronPolicy.REVERSIBLE | AltronPolicy.APPROVAL_REQUIRED | {"HUMAN_REVIEW", "NO_ACTION"}:
            raise ValueError("Action is not allowlisted.")
        event = {"event": "response_action", "incident_id": str(incident_id)[:80], "action": action,
                 "status": str(status)[:32], "actor": str(actor)[:80], "details": details if isinstance(details, dict) else {}}
        self.store.add_action(
            event["incident_id"], event["action"], event["status"],
            event["actor"], event["details"],
        )
        self._audit(event)
        return {"recorded": True, **event}

    def record_model_assessment(self, assessment):
        """Record bounded LLM analysis as advisory evidence, never as authority."""
        if not isinstance(assessment, dict):
            raise ValueError("Model assessment must be an object.")
        safe = {
            "source_ip": str(assessment.get("source_ip", ""))[:64],
            "status": str(assessment.get("status", "unknown"))[:24],
            "model": str(assessment.get("model", ""))[:128],
            "confidence": max(0, min(100, int(assessment.get("confidence", 0) or 0))),
            "summary": str(assessment.get("summary") or assessment.get("error") or "")[:500],
            "response_action": str((assessment.get("response") or {}).get("action", "HUMAN_REVIEW"))[:32],
        }
        safe["authority"] = "advisory_only"
        self._audit({"event": "model_assessment_recorded", "assessment": safe})
        return safe

    def record_case_outcome(self, incident_id, verdict, analyst, summary, tags=None, evidence_refs=None):
        """Persist an explicitly analyst-reviewed outcome; it grants no response authority."""
        if self.store.get_incident(incident_id) is None:
            raise KeyError("Unknown ULTRON incident.")
        record = self.case_memory.record_reviewed_outcome(
            incident_id, verdict, analyst, summary, tags=tags, evidence_refs=evidence_refs
        )
        try:
            self.knowledge_graph.add_reviewed_outcome(record)
        except Exception as exc:
            self._audit({"event": "knowledge_graph_review_link_failed",
                         "incident_id": str(incident_id)[:80],
                         "error": str(exc)[:200], "authority": "non_blocking_enrichment"})
        self._audit({"event": "case_outcome_reviewed", "incident_id": str(incident_id)[:80],
                     "memory_record_id": record["id"], "verdict": record["verdict"],
                     "analyst": record["analyst"], "authority": "context_only"})
        return record

    def search_case_memory(self, query="", verdict=None, limit=20):
        return self.case_memory.search(query=query, verdict=verdict, limit=limit)

    def knowledge_graph_snapshot(self, limit=100):
        return self.knowledge_graph.snapshot(limit=limit)

    def critique_investigation(self, incident_id):
        investigations = self.store.list_investigations(incident_id)
        if not investigations:
            investigation = self.investigate(incident_id)
        else:
            investigation = investigations[0]
        return {"incident_id": str(incident_id)[:80],
                "critique": critique_investigation_result(investigation),
                "authority": "advisory_only"}

    def attach_evidence_reference(self, incident_id, reference, actor):
        if self.store.get_incident(incident_id) is None:
            raise KeyError("Unknown ULTRON incident.")
        attached = self.evidence_references.attach(incident_id, reference, actor)
        try:
            self.knowledge_graph.ingest_incident({
                "id": str(incident_id)[:80],
                "evidence_refs": [attached["reference"]],
            })
            attached["graph_linked"] = True
        except Exception as exc:
            attached["graph_linked"] = False
            self._audit({"event": "evidence_graph_link_failed",
                         "incident_id": str(incident_id)[:80],
                         "reference_id": attached["reference"]["id"],
                         "error": str(exc)[:200], "authority": "non_blocking_enrichment"})
        self._audit({"event": "evidence_reference_attached", "incident_id": str(incident_id)[:80],
                     "reference_id": attached["reference"]["id"], "actor": str(actor)[:80],
                     "graph_linked": attached["graph_linked"],
                     "authority": "metadata_pointer_only"})
        return attached

    def list_evidence_references(self, incident_id, limit=50):
        if self.store.get_incident(incident_id) is None:
            raise KeyError("Unknown ULTRON incident.")
        return {"incident_id": str(incident_id)[:80],
                "references": self.evidence_references.get_for_incident(incident_id, limit),
                "authority": "metadata_pointer_only"}

    def learning_proposals(self, minimum_samples=5):
        candidates = build_learning_proposals(self.case_memory, minimum_samples=minimum_samples)
        saved = self.learning_proposals_store.save_candidates(candidates["proposals"])
        candidates["proposals"] = saved
        candidates["proposal_store"] = self.learning_proposals_store.status()
        return candidates

    def list_learning_proposals(self, limit=50, status=None):
        return self.learning_proposals_store.list(limit=limit, status=status)

    def review_learning_proposal(self, proposal_id, decision, reviewer, rationale):
        result = self.learning_proposals_store.review(proposal_id, decision, reviewer, rationale)
        self._audit({"event": "learning_proposal_reviewed", "proposal_id": result["id"],
                     "version": result["version"], "decision": result["status"],
                     "reviewer": result["reviewer"], "authority": "no_policy_change"})
        return result

    def evaluate_learning_proposal(self, proposal_id, dataset_id, sample_count,
                                   precision, recall, f1, evaluator, summary):
        result = self.learning_proposals_store.record_evaluation(
            proposal_id, dataset_id, sample_count, precision, recall, f1, evaluator, summary
        )
        self._audit({"event": "learning_proposal_evaluated", "proposal_id": result["id"],
                     "dataset_id": result["evaluation"]["dataset_id"],
                     "sample_count": result["evaluation"]["sample_count"],
                     "authority": "offline_evaluation_record_only"})
        return result

    def rollback_learning_proposal(self, proposal_id, reviewer, rationale):
        result = self.learning_proposals_store.rollback(proposal_id, reviewer, rationale)
        self._audit({"event": "learning_proposal_rolled_back", "proposal_id": result["id"],
                     "version": result["version"], "reviewer": reviewer,
                     "authority": "proposal_state_only_no_runtime_change"})
        return result

    def close(self):
        for store_name in ("store", "knowledge_graph", "evidence_references",
                           "learning_proposals_store"):
            store = getattr(self, store_name, None)
            close = getattr(store, "close", None)
            if callable(close):
                close()

    def status(self):
        p = self.policy.get()
        counts = self.store.counts()
        return {"enabled": p["enabled"], "automation_level": p["automation_level"], "brain": "ready",
            "open_incidents": counts["open"], "active_incidents": counts["active"],
            "incidents_seen": counts["total"],
            "correlation": self.correlator.status(),
            "detection_intelligence": self.detection_intelligence.status(),
            "case_memory": self.case_memory.status(),
            "knowledge_graph": self.knowledge_graph.status(),
            "evidence_references": self.evidence_references.status(),
            "learning_proposals": self.learning_proposals_store.status(),
            "intelligence_foundation": {
                "evidence_contract": "metadata_only_with_source_and_integrity_fields",
                "self_critique": "deterministic_advisory_checks",
                "adaptive_learning": "review_only_offline_proposals",
                "automatic_model_training": False,
                "multi_agent_orchestration": "specialist_role_scoped_tools",
                "learning_proposal_lifecycle": "versioned_reviewed_evaluated_rollbackable",
            },
            "capabilities": ["incident triage and evidence-gap analysis",
                "bounded cross-alert correlation across source activity",
                "policy-gated five-minute temporary blocking through the existing IPDS response engine",
                "SHA-256 evidence manifests and JSONL event timelines",
                "offline typed IOC lookup and feed import", "loopback honeypot listeners",
                "authorized-scope red-team planning", "SOC workflows and recovery guidance",
                "provenance-aware knowledge graph", "evidence coverage assessment and investigation critique",
                "analyst-reviewed offline tuning proposals"],
            "limitations": ["No unrestricted shell or remote command execution.", "No autonomous destructive actions.",
                "No external reputation claims without a provider.", "Firewall rule state is not independently verified by the current adapter.", "Forensic conclusions require analyst validation.",
                "Red-team tasks require explicit authorized scope."]}
