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

    def test_lateral_movement_requires_remote_auth_from_matching_source(self):
        self.engine.analyze(self.event(
            "admin-connection", "network", source_ip="203.0.113.9",
            destination_ip="192.0.2.10", destination_port=22))
        mismatch = self.engine.analyze(self.event(
            "remote-logon-mismatch", "authentication", source_ip="203.0.113.10",
            remote=True, action="remote_logon", outcome="success"))
        self.assertNotIn("ULTRON.LATERAL.REMOTE_ADMIN_ACTIVITY",
                         [item["rule_id"] for item in mismatch["findings"]])
        local = self.engine.analyze(self.event(
            "local-logon", "authentication", source_ip="203.0.113.9",
            remote=False, action="remote_logon", outcome="success"))
        self.assertNotIn("ULTRON.LATERAL.REMOTE_ADMIN_ACTIVITY",
                         [item["rule_id"] for item in local["findings"]])

    def test_finding_cooldown_prevents_repeated_incident_floods(self):
        result = None
        for index in range(5):
            result = self.engine.analyze(self.event(
                f"cooldown-{index}", "authentication",
                source_ip="203.0.113.88", identity_ref=f"actor-{index}",
                outcome="failure"))
        self.assertEqual(len(result["findings"]), 1)
        suppressed = self.engine.analyze(self.event(
            "cooldown-5", "authentication", source_ip="203.0.113.88",
            identity_ref="actor-5", outcome="failure"))
        self.assertEqual(suppressed["findings"], [])
        self.assertEqual(suppressed["suppressed_findings"], 1)
        self.clock[0] += 301
        after_cooldown = self.engine.analyze(self.event(
            "cooldown-6", "authentication", source_ip="203.0.113.88",
            identity_ref="actor-6", outcome="failure"))
        self.assertEqual(len(after_cooldown["findings"]), 1)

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

    def test_unknown_socket_byte_volume_does_not_pollute_egress_baseline(self):
        for index in range(8):
            self.engine.analyze(self.event(
                f"socket-{index}", "network",
                destination_ip="203.0.113.30", destination_port=443))
        self.assertEqual(self.engine.status()["tracked_hosts"], 0)
        result = self.engine.analyze(self.event(
            "known-volume", "network", destination_ip="203.0.113.31",
            destination_port=443, bytes_out=6_000_000))
        self.assertNotIn("ULTRON.BEHAVIOR.NETWORK_EGRESS_BASELINE",
                         [item["rule_id"] for item in result["findings"]])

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

    def test_windows_service_creation_is_a_reviewable_persistence_signal(self):
        result = self.engine.analyze(self.event(
            "service-created", "process", process_name="service",
            action="service_created", source="windows_system_log",
            source_type="endpoint"))
        finding = next(item for item in result["findings"]
                       if item["rule_id"] == "ULTRON.PERSISTENCE.SERVICE_CREATED")
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertTrue(finding["requires_analyst_validation"])
        self.assertIn("not retained", finding["rationale"])

    def test_windows_security_and_system_sources_have_separate_freshness(self):
        self.engine.analyze(self.event(
            "win-auth-source", "authentication", outcome="success",
            source="windows_security_log", source_type="identity"))
        self.engine.analyze(self.event(
            "win-system-source", "process", process_name="service",
            action="service_created", source="windows_system_log",
            source_type="endpoint"))
        coverage = {
            item["source"]: item for item in self.engine.status()["source_coverage"]
        }
        self.assertEqual(coverage["windows_security_log"]["events"], 1)
        self.assertEqual(coverage["windows_system_log"]["events"], 1)

    def test_insider_sensitive_data_access_burst_uses_pseudonymous_identity(self):
        result = None
        for index in range(10):
            result = self.engine.analyze(self.event(
                f"access-{index}", "data_access",
                identity_ref="employee@example.invalid",
                access_type="download", resource_class="restricted",
                bytes_read=1000, record_count=100,
                source="identity_provider", source_type="identity", parse_quality=92))
        self.assertIn("ULTRON.INSIDER.SENSITIVE_DATA_ACCESS_BURST",
                      [item["rule_id"] for item in result["findings"]])
        self.assertNotIn("employee", str(result))
        self.assertEqual(result["event"]["source"], "identity_provider")
        self.assertEqual(result["event"]["parse_quality"], 92)

    def test_vulnerability_prioritization_combines_exposure_and_asset_criticality(self):
        result = self.engine.analyze(self.event(
            "vuln-1", "vulnerability", cve="CVE-2026-12345", cvss=9.8,
            asset_ref="finance-db", asset_criticality="critical",
            internet_exposed=True, known_exploited=True,
            source="vulnerability_feed", source_type="vulnerability"))
        finding = next(item for item in result["findings"]
                       if item["rule_id"] == "ULTRON.VULN.EXPOSURE_PRIORITIZATION")
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertIn("100/100", finding["rationale"])
        self.assertNotIn("finance-db", str(result))

    def test_invalid_cve_and_non_finite_cvss_are_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.analyze(self.event("vuln-bad", "vulnerability", cve="not-a-cve"))
        with self.assertRaises(ValueError):
            self.engine.analyze(self.event("vuln-nan", "vulnerability",
                                           cve="CVE-2026-12345", cvss=float("nan")))

    def test_posture_regression_is_a_trend_not_a_prediction(self):
        for index, score in enumerate((90, 92, 88)):
            self.engine.analyze(self.event(
                f"posture-{index}", "posture", posture_score=score,
                asset_criticality="high", failed_controls=1))
        result = self.engine.analyze(self.event(
            "posture-drop", "posture", posture_score=65,
            asset_criticality="high", failed_controls=12))
        finding = next(item for item in result["findings"]
                       if item["rule_id"] == "ULTRON.POSTURE.RISK_REGRESSION")
        self.assertIn("not a forecast", finding["rationale"])

    def test_labeled_fixture_evaluation_reports_confusion_metrics(self):
        positive = [
            self.event(f"eval-positive-{i}", "authentication",
                       source_ip="203.0.113.91", identity_ref=f"user-{i}",
                       outcome="failure")
            for i in range(5)
        ]
        negative = [self.event(
            "eval-negative", "authentication", source_ip="203.0.113.92",
            identity_ref="one-user", outcome="failure")]
        report = DetectionIntelligence.evaluate_labeled_scenarios([
            {"events": positive, "expected_rules": ["ULTRON.IDENTITY.PASSWORD_SPRAY"]},
            {"events": negative, "expected_rules": []},
        ])
        metrics = report["rule_metrics"]["ULTRON.IDENTITY.PASSWORD_SPRAY"]
        self.assertEqual(report["scope"], "labelled_fixture_scenarios_only")
        self.assertEqual(metrics["true_positive"], 1)
        self.assertEqual(metrics["false_positive"], 0)
        self.assertEqual(metrics["false_negative"], 0)
        self.assertEqual(metrics["true_negative"], 1)
        self.assertFalse(report["production_quality_claim"])

    def test_source_metadata_is_retained_in_finding_evidence_refs(self):
        first = self.event("source-1", "authentication",
                           source_ip="203.0.113.93", identity_ref="u1",
                           outcome="failure", observed_at="2026-12-24T10:00:00Z",
                           source="identity_provider", source_type="identity",
                           parse_quality=80)
        second = self.event("source-2", "authentication",
                            source_ip="203.0.113.93", identity_ref="u2",
                            outcome="failure", observed_at="2026-12-24T10:00:01Z",
                            source="identity_provider", source_type="identity",
                            parse_quality=90)
        self.engine.analyze(first)
        self.engine.analyze(second)
        for index in range(3):
            result = self.engine.analyze(self.event(
                f"source-{index+3}", "authentication",
                source_ip="203.0.113.93", identity_ref=f"u{index+3}",
                outcome="failure", observed_at=f"2026-12-24T10:00:0{index+2}Z",
                source="identity_provider", source_type="identity",
                parse_quality=90))
        finding = next(item for item in result["findings"]
                       if item["rule_id"] == "ULTRON.IDENTITY.PASSWORD_SPRAY")
        self.assertEqual(finding["event_refs"][0]["observed_at"], "2026-12-24T10:00:00+00:00")
        self.assertEqual(finding["event_refs"][0]["source_type"], "identity")
        identity_source = next(
            item for item in result["state"]["source_coverage"]
            if item["source"] == "identity_provider"
        )
        self.assertEqual(identity_source["last_parse_quality"], 90)

    def test_brain_batch_accepts_bounded_provider_events_and_reports_rejections(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            brain = AltronBrain(
                AltronPolicy(str(root / "policy.json")),
                str(root / "audit.jsonl"),
                str(root / "incidents.sqlite3"),
            )
            try:
                result = brain.analyze_telemetry_batch([
                    self.event("batch-ok", "cloud_audit", action="role_granted",
                               source="cloud_audit", source_type="cloud"),
                    self.event("batch-bad", "unknown", action="shell"),
                ])
                self.assertEqual(result["accepted"], 1)
                self.assertEqual(result["rejected"], 1)
                self.assertEqual(result["findings"], 1)
                self.assertEqual(result["authority"], "advisory_only")
                with self.assertRaises(ValueError):
                    brain.analyze_telemetry_batch([self.event(str(i), "network") for i in range(101)])
            finally:
                brain.close()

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
                        outcome="failure",
                        observed_at=f"2026-12-24T10:00:0{index}Z",
                        source="identity_provider", source_type="identity",
                        parse_quality=90))
                self.assertEqual(len(result["linked_incidents"]), 1)
                incident_id = result["linked_incidents"][0]["incident_id"]
                incident = brain.get_incident(incident_id)
                self.assertEqual(incident["category"], "ULTRON.IDENTITY.PASSWORD_SPRAY")
                self.assertEqual(len(incident["evidence_refs"]), 5)
                collected = {item["collected_at"] for item in incident["evidence_refs"]}
                self.assertEqual(len(collected), 5)
                self.assertEqual(brain.status()["detection_intelligence"]["persistent"], False)
            finally:
                brain.close()


if __name__ == "__main__":
    unittest.main()
