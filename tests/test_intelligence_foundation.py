import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from altron.brain import AltronBrain, AltronPolicy
from altron.intelligence_foundation import (
    KnowledgeGraphStore, assess_evidence_confidence, build_learning_proposals,
    critique_investigation, normalize_evidence_reference,
)


class EvidenceContractTests(unittest.TestCase):
    def test_reference_is_metadata_only_and_redacts_secrets(self):
        item = normalize_evidence_reference({
            "id": "pcap:case-1", "kind": "pcap", "source": "local_evidence",
            "sha256": "a" * 64, "description": "token=private-value",
        })
        self.assertFalse(item["content_included"])
        self.assertEqual(item["integrity"], "sha256_recorded")
        self.assertNotIn("private-value", str(item))

    def test_invalid_digest_and_timestamp_are_rejected(self):
        with self.assertRaises(ValueError):
            normalize_evidence_reference({"id": "e1", "sha256": "not-a-hash"})
        with self.assertRaises(ValueError):
            normalize_evidence_reference({"id": "e1", "sha256": "a" * 65})
        with self.assertRaises(ValueError):
            normalize_evidence_reference({"id": "e1", "timestamp": "yesterday"})

    def test_confidence_is_a_coverage_band_not_attack_probability(self):
        result = assess_evidence_confidence([
            {"id": "a", "source": "sensor-a", "sha256": "a" * 64},
            {"id": "b", "source": "sensor-b", "sha256": "b" * 64},
            {"id": "c", "source": "sensor-c"},
        ])
        self.assertEqual(result["band"], "strong_coverage")
        self.assertIn("not a calibrated attack probability", result["meaning"])


class KnowledgeGraphTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.graph = KnowledgeGraphStore(Path(self.temp.name) / "graph.sqlite3", clock=lambda: 1000)

    def tearDown(self):
        self.graph.close()
        self.temp.cleanup()

    def test_incident_graph_links_source_category_correlation_and_evidence(self):
        result = self.graph.ingest_incident({
            "id": "INC-1", "source_ip": "203.0.113.10", "severity": "HIGH",
            "category": "SQLi",
            "correlation": {"correlation_id": "CORR-1", "categories": ["SQLi", "XSS"]},
            "evidence_refs": [{"id": "EV-1", "kind": "pcap", "source": "local",
                               "sha256": "c" * 64}],
        })
        snapshot = self.graph.snapshot()
        self.assertEqual(result["authority"], "context_only")
        self.assertEqual(snapshot["node_count"], 5)
        self.assertEqual(snapshot["edge_count"], 4)
        self.assertEqual({edge["relation"] for edge in snapshot["edges"]},
                         {"observed_source", "classified_as", "member_of", "supported_by_reference"})

    def test_repeated_incident_updates_do_not_duplicate_nodes_or_edges(self):
        item = {"id": "INC-2", "source_ip": "203.0.113.11", "category": "XSS"}
        self.graph.ingest_incident(item)
        self.graph.ingest_incident(item)
        self.assertEqual(self.graph.status()["node_count"], 3)
        self.assertEqual(self.graph.status()["edge_count"], 2)

    def test_graph_links_assets_identities_and_valid_mitre_techniques(self):
        self.graph.ingest_incident({
            "id": "INC-ASSET",
            "asset": {"id": "asset:server-1", "name": "sensitive-hostname", "kind": "server", "criticality": "high"},
            "identity": {"id": "identity:user-7", "name": "private-user-name", "kind": "user"},
            "mitre_techniques": ["T1078", {"id": "T1021.002", "name": "Remote Services"},
                                 "T999", "T1059.001;DROP"],
        })
        snapshot = self.graph.snapshot()
        types = {node["type"] for node in snapshot["nodes"]}
        self.assertTrue({"asset", "identity", "technique"}.issubset(types))
        labels = " ".join(node["label"] for node in snapshot["nodes"])
        self.assertNotIn("sensitive-hostname", labels)
        self.assertNotIn("private-user-name", labels)
        self.assertNotIn("Remote Services", labels)
        techniques = [node["properties"].get("technique_id") for node in snapshot["nodes"]
                      if node["type"] == "technique"]
        self.assertEqual(set(techniques), {"T1078", "T1021.002"})

    def test_snapshot_limit_is_bounded(self):
        for index in range(10):
            self.graph.ingest_incident({"id": f"INC-{index}", "source_ip": f"203.0.113.{index+1}"})
        snapshot = self.graph.snapshot(limit=2)
        self.assertEqual(snapshot["returned_nodes"], 2)
        self.assertTrue(snapshot["truncated"])

    def test_concurrent_ingestion_is_serialized_safely(self):
        def ingest(index):
            return self.graph.ingest_incident({
                "id": f"THREAD-{index}", "source_ip": f"198.51.100.{index+1}",
                "category": "concurrent_test",
            })
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(ingest, range(20)))
        self.assertEqual(len(results), 20)
        self.assertEqual(self.graph.status()["node_count"], 41)
        self.assertEqual(self.graph.status()["edge_count"], 40)


class IntelligenceQualityTests(unittest.TestCase):
    def test_critique_flags_hypotheses_without_linked_evidence(self):
        result = critique_investigation({
            "observed_facts": ["A high severity alert was recorded."],
            "hypotheses": ["Possible multi-stage attack."],
            "evidence_refs": [], "evidence_gaps": [],
            "confidence": 80,
        })
        codes = {item["code"] for item in result["findings"]}
        self.assertIn("no_linked_evidence", codes)
        self.assertIn("hypotheses_not_evidence_linked", codes)
        self.assertIn("confidence_needs_review", codes)
        self.assertEqual(result["authority"], "advisory_only")

    def test_learning_proposals_require_repeated_analyst_reviews(self):
        class Memory:
            def search(self, **_kwargs):
                return {"records": [
                    {"incident_id": f"INC-{index}", "verdict": "false_positive",
                     "tags": ["scanner_noise"]} for index in range(5)
                ]}
        result = build_learning_proposals(Memory())
        self.assertEqual(len(result["proposals"]), 1)
        self.assertFalse(result["automatic_changes"])
        self.assertEqual(result["proposals"][0]["status"], "candidate_requires_human_review")

    def test_mixed_reviews_do_not_create_a_tuning_proposal(self):
        class Memory:
            def search(self, **_kwargs):
                return {"records": [
                    {"incident_id": f"INC-{index}", "verdict": "false_positive" if index < 3 else "true_positive",
                     "tags": ["mixed_signal"]} for index in range(5)
                ]}
        self.assertEqual(build_learning_proposals(Memory())["proposals"], [])


class BrainIntegrationTests(unittest.TestCase):
    def test_incident_ingestion_investigation_and_review_feed_shared_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            brain = AltronBrain(
                policy=AltronPolicy(root / "policy.json"),
                incident_db_path=str(root / "incidents.sqlite3"),
                correlation_store_path=str(root / "correlation.sqlite3"),
                case_memory_path=str(root / "memory.sqlite3"),
                knowledge_graph_path=str(root / "graph.sqlite3"),
                audit_path=str(root / "audit.jsonl"),
            )
            incident = brain.ingest_incident({
                "source_ip": "203.0.113.25", "severity": "HIGH",
                "category": "XSS", "signature": "Synthetic test alert",
                "evidence_refs": [{"id": "EV-25", "source": "test_sensor",
                                   "sha256": "d" * 64}],
            })
            investigation = brain.investigate(incident["id"])
            self.assertIn("self_critique", investigation)
            self.assertEqual(investigation["evidence_assessment"]["reference_count"], 1)
            review = brain.record_case_outcome(
                incident["id"], "false_positive", "analyst-test",
                "Synthetic reviewed test outcome", tags=["test-tag"])
            self.assertEqual(review["verdict"], "false_positive")
            graph = brain.knowledge_graph_snapshot()
            self.assertGreaterEqual(graph["node_count"], 5)
            incident_node = next(node for node in graph["nodes"] if node["type"] == "incident")
            self.assertEqual(incident_node["properties"]["severity"], "HIGH")
            self.assertIn("knowledge_graph", brain.status())
            attached = brain.attach_evidence_reference(
                incident["id"], {"id":"EV-UI-1","source":"operator","sha256":"f"*64},
                "analyst-test")
            self.assertEqual(attached["reference"]["id"], "EV-UI-1")
            self.assertTrue(attached["graph_linked"])
            investigation = brain.investigate(incident["id"])
            self.assertEqual(investigation["evidence_assessment"]["reference_count"], 2)
            self.assertEqual(brain.list_evidence_references(incident["id"])["references"][0]["reference"]["id"],
                             "EV-UI-1")
            preserved = next(node for node in brain.knowledge_graph_snapshot()["nodes"]
                             if node["type"] == "incident")
            self.assertEqual(preserved["properties"]["severity"], "HIGH")
            brain.close()



class EvidenceAndLearningStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_evidence_references_are_metadata_only_deduplicated(self):
        from altron.intelligence_foundation import EvidenceReferenceStore
        store = EvidenceReferenceStore(self.root / "evidence.sqlite3", clock=lambda: 1000)
        try:
            first = store.attach("INC-1", {"id":"EV-1","source":"operator",
                "sha256":"e"*64,"description":"password=hunter2"}, "analyst")
            second = store.attach("INC-1", {"id":"EV-1","source":"operator",
                "sha256":"e"*64}, "analyst")
            self.assertEqual(first["reference"]["id"], "EV-1")
            self.assertEqual(second["reference"]["id"], "EV-1")
            self.assertNotIn("hunter2", str(store.get_for_incident("INC-1")))
            self.assertEqual(store.status()["references"], 1)
        finally:
            store.close()

    def test_learning_proposal_lifecycle_is_versioned_reviewed_evaluated_and_rollbackable(self):
        from altron.intelligence_foundation import LearningProposalStore
        store = LearningProposalStore(self.root / "proposals.sqlite3", clock=lambda: 1000)
        try:
            candidate = {"tag":"scanner_noise","sample_count":5,"dominant_reviewed_verdict":"benign"}
            saved = store.save_candidates([candidate])[0]
            same = store.save_candidates([candidate])[0]
            self.assertEqual(saved["id"], same["id"])
            reviewed = store.review(saved["id"], "approved", "analyst-1", "Reviewed offline candidate.")
            self.assertEqual(reviewed["status"], "approved")
            evaluated = store.record_evaluation(saved["id"], "fixture-v1", 50,
                0.91, 0.88, 0.89, "analyst-1", "Offline fixture evaluation.")
            self.assertEqual(evaluated["evaluation"]["dataset_id"], "fixture-v1")
            rolled = store.rollback(saved["id"], "analyst-1", "Rollback requested after review.")
            self.assertEqual(rolled["status"], "rolled_back")
            version_two = store.save_candidates([dict(candidate, sample_count=7)])[0]
            self.assertEqual(version_two["version"], 2)
            self.assertEqual(version_two["status"], "proposed")
        finally:
            store.close()

    def test_learning_review_rejects_invalid_metrics_and_illegal_transitions(self):
        from altron.intelligence_foundation import LearningProposalStore
        store = LearningProposalStore(self.root / "proposals-invalid.sqlite3")
        try:
            proposal = store.save_candidates([{"tag":"test","sample_count":5}])[0]
            with self.assertRaises(ValueError):
                store.record_evaluation(proposal["id"], "fixture", 5, 1.2, 0.5, 0.6,
                                        "analyst", "invalid precision")
            with self.assertRaises(ValueError):
                store.record_evaluation(proposal["id"], "fixture", 5.5, 0.5, 0.5, 0.5,
                                        "analyst", "non-integer sample count")
            with self.assertRaises(ValueError):
                store.record_evaluation(proposal["id"], "fixture", 5, float("nan"), 0.5, 0.5,
                                        "analyst", "non-finite metric")
            with self.assertRaises(ValueError):
                store.rollback(proposal["id"], "analyst", "Cannot rollback a proposed item.")
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
