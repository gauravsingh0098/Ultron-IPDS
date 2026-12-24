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
            brain.knowledge_graph.close()
            brain.store.close()


if __name__ == "__main__":
    unittest.main()
