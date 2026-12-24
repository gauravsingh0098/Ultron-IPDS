import tempfile
import unittest
from pathlib import Path

from altron.brain import AltronBrain, AltronPolicy


class InvestigationWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.brain = AltronBrain(
            AltronPolicy(str(root / "policy.json")),
            str(root / "audit.jsonl"),
            str(root / "incidents.sqlite3"),
        )

    def tearDown(self):
        self.brain.close()
        self.tmp.cleanup()

    def test_investigation_reconstructs_bounded_evidence_linked_timeline(self):
        first = self.brain.ingest_incident({
            "id": "scan-01", "source_ip": "203.0.113.44",
            "severity": "MEDIUM", "category": "Port Scan",
            "signature": "TCP port scan", "threat_score": 30,
        })
        second = self.brain.ingest_incident({
            "id": "exploit-01", "source_ip": "203.0.113.44",
            "severity": "HIGH", "category": "SQLi",
            "signature": "SQL injection attempt", "threat_score": 70,
        })
        result = self.brain.investigate(second["id"])
        self.assertEqual(result["authority"], "read_only_advisory")
        self.assertEqual(result["workflow"][0], "plan")
        self.assertGreaterEqual(len(result["timeline"]), 2)
        self.assertIn(first["id"], result["related_incident_ids"])
        self.assertEqual(result["root_cause_candidates"][0]["status"], "unconfirmed")
        self.assertTrue(result["evidence_gaps"])
        self.assertTrue(result["investigation_quality"]["missing_telemetry_is_not_negative_evidence"])
        self.assertIn("finding_count", result["self_critique"])

    def test_threat_hunt_is_bounded_and_searches_only_incident_metadata(self):
        self.brain.ingest_incident({
            "id": "hunt-01", "source_ip": "203.0.113.45",
            "severity": "HIGH", "category": "Authentication",
            "signature": "Repeated failed login", "threat_score": 65,
        })
        result = self.brain.threat_hunt("failed login")
        self.assertEqual(result["source"], "persisted_normalized_incidents")
        self.assertTrue(result["read_only"])
        self.assertEqual(result["match_count"], 1)
        self.assertNotIn("topsecret", str(result).lower())

    def test_reports_are_typed_and_cannot_claim_confirmed_root_cause(self):
        incident = self.brain.ingest_incident({
            "id": "report-01", "source_ip": "203.0.113.46",
            "severity": "HIGH", "category": "Web", "signature": "XSS",
        })
        self.brain.investigate(incident["id"])
        executive = self.brain.investigation_report(incident["id"], "executive")
        audit = self.brain.investigation_report(incident["id"], "audit")
        self.assertEqual(executive["report_type"], "executive")
        self.assertIn("unconfirmed", executive["risk_statement"])
        self.assertEqual(audit["report_type"], "audit")
        with self.assertRaises(ValueError):
            self.brain.investigation_report(incident["id"], "deployment")


if __name__ == "__main__":
    unittest.main()
