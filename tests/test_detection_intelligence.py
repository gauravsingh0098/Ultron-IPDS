import tempfile
import unittest
from pathlib import Path

from altron.brain import AltronBrain, AltronPolicy
from altron.detection_intelligence import DetectionIntelligence


class DetectionIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.clock = [1000.0]
        self.engine = DetectionIntelligence(clock=lambda: self.clock[0])

    def event(self, event_id, event_type, **kwargs):
        return {"event_id": event_id, "event_type": event_type,
                "observed_at": "2026-12-24T10:00:00Z", "host_id": "host-a", **kwargs}

    def test_password_spray_requires_multiple_identities_and_repeated_failures(self):
        result = None
        for index in range(5):
            result = self.engine.analyze(self.event(
                f"auth-{index}", "authentication", source_ip="203.0.113.9",
                identity_ref=f"opaque-{index}", outcome="failure"))
        self.assertIn("ULTRON.IDENTITY.PASSWORD_SPRAY",
                      [item["rule_id"] for item in result["findings"]])
        self.assertEqual(result["authority"], "advisory_only")
        self.assertTrue(result["event"]["identity_ref"].startswith("identity-"))

    def test_ransomware_metadata_burst_does_not_collect_paths_or_contents(self):
        result = None
        for index in range(5):
            result = self.engine.analyze(self.event(
                f"file-{index}", "file", operation="rename", file_count=10))
        finding = next(item for item in result["findings"]
                       if item["rule_id"] == "ULTRON.RANSOMWARE.FILE_ACTIVITY_BURST")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertNotIn("file_path", result["event"])
        self.assertNotIn("file_contents", result["event"])

    def test_large_egress_to_new_destination_is_advisory(self):
        result = self.engine.analyze(self.event(
            "net-1", "network", destination_ip="203.0.113.20",
            destination_port=443, bytes_out=12_000_000))
        self.assertIn("ULTRON.EXFIL.LARGE_EGRESS_NEW_DESTINATION",
                      [item["rule_id"] for item in result["findings"]])

    def test_lateral_movement_requires_admin_network_and_remote_logon(self):
        first = self.engine.analyze(self.event(
            "net-admin", "network", destination_ip="203.0.113.50",
            destination_port=445, bytes_out=100))
        self.assertEqual(first["findings"], [])
        result = self.engine.analyze(self.event(
            "remote-logon", "authentication", remote=True,
            action="remote_logon", outcome="success", source_ip="203.0.113.2"))
        self.assertIn("ULTRON.LATERAL.REMOTE_ADMIN_ACTIVITY",
                      [item["rule_id"] for item in result["findings"]])

    def test_event_fields_are_allowlisted_and_sensitive_identifiers_are_pseudonymized(self):
        raw = self.event(
            "operator-supplied-id", "authentication",
            source_ip="203.0.113.19", identity_ref="alice@example.invalid",
            outcome="failure", username="alice", command_line="secret-command",
            file_path="/home/alice/private.txt", payload="secret-payload")
        normalized = self.engine.normalize_event(raw)
        encoded = str(normalized).lower()
        self.assertNotIn("alice", encoded)
        self.assertNotIn("secret-command", encoded)
        self.assertNotIn("private.txt", encoded)
        self.assertNotIn("secret-payload", encoded)
        self.assertNotEqual(normalized["event_id"], "operator-supplied-id")
        self.assertNotEqual(normalized["identity_ref"], "alice@example.invalid")

    def test_duplicate_events_and_invalid_fields_are_rejected(self):
        raw = self.event("same", "network", bytes_out=1)
        self.engine.analyze(raw)
        self.assertTrue(self.engine.analyze(raw)["duplicate"])
        with self.assertRaises(ValueError):
            self.engine.analyze(self.event("bad-ip", "network", source_ip="not-an-ip"))
        with self.assertRaises(ValueError):
            self.engine.analyze(self.event("bad-type", "shell", action="execute"))

    def test_process_chain_and_cloud_audit_findings_are_explainable(self):
        process = self.engine.analyze(self.event(
            "proc-1", "process", parent_process="winword.exe",
            process_name="powershell.exe"))
        self.assertIn("ULTRON.PROCESS.OFFICE_SPAWNED_SCRIPT",
                      [item["rule_id"] for item in process["findings"]])
        cloud = self.engine.analyze(self.event(
            "cloud-1", "cloud_audit", action="role_granted"))
        self.assertIn("ULTRON.CLOUD.SENSITIVE_AUDIT_ACTION",
                      [item["rule_id"] for item in cloud["findings"]])

    def test_brain_links_detection_findings_to_incidents_and_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            brain = AltronBrain(
                AltronPolicy(str(root / "policy.json")),
                str(root / "audit.jsonl"),
                str(root / "incidents.sqlite3"),
            )
            try:
                result = None
                for index in range(5):
                    result = brain.analyze_telemetry_event(self.event(
                        f"auth-brain-{index}", "authentication",
                        source_ip="203.0.113.77", identity_ref=f"identity-{index}",
                        outcome="failure"))
                self.assertEqual(len(result["linked_incidents"]), 1)
                incident_id = result["linked_incidents"][0]["incident_id"]
                incident = brain.get_incident(incident_id)
                self.assertEqual(incident["category"], "ULTRON.IDENTITY.PASSWORD_SPRAY")
                self.assertTrue(incident["evidence_refs"])
                self.assertEqual(brain.status()["detection_intelligence"]["persistent"], False)
            finally:
                brain.close()


if __name__ == "__main__":
    unittest.main()
