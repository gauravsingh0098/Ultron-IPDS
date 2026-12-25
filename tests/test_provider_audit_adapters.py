import unittest
from pathlib import Path
import tempfile

from altron.brain import AltronBrain, AltronPolicy
from altron.provider_audit_adapters import ProviderAuditExportAdapter


class ProviderAuditAdapterTests(unittest.TestCase):
    def test_aws_cloudtrail_maps_authentication_and_privilege_events_without_names(self):
        export = {
            "Records": [
                {
                    "eventName": "ConsoleLogin",
                    "eventTime": "2026-12-24T10:00:00Z",
                    "sourceIPAddress": "203.0.113.10",
                    "userIdentity": {"arn": "arn:aws:iam::123456789012:user/alice"},
                    "responseElements": {"ConsoleLogin": "Failure"},
                },
                {
                    "eventName": "AttachRolePolicy",
                    "eventSource": "iam.amazonaws.com",
                    "eventTime": "2026-12-24T10:00:01Z",
                    "userIdentity": {"principalId": "AIDATEST:alice"},
                },
                {
                    "eventName": "UnrelatedEvent",
                    "eventSource": "unrelated.amazonaws.com",
                    "eventTime": "2026-12-24T10:00:02Z",
                    "userIdentity": {"userName": "alice"},
                },
            ]
        }
        result = ProviderAuditExportAdapter.parse_aws_cloudtrail(export)
        self.assertEqual(result["accepted"], 2)
        self.assertEqual(result["events"][0]["event_type"], "authentication")
        self.assertEqual(result["events"][0]["outcome"], "failure")
        self.assertEqual(result["events"][0]["source_ip"], "203.0.113.10")
        self.assertEqual(result["events"][1]["event_type"], "cloud_audit")
        self.assertEqual(result["events"][1]["action"], "privilege_escalated")
        self.assertNotIn("alice", str(result))
        self.assertNotIn("123456789012", str(result))
        self.assertFalse(result["credentials_used"])
        self.assertFalse(result["api_calls_performed"])


    def test_cloudtrail_event_ids_are_stable_when_record_order_changes(self):
        first = {
            "eventID": "cloudtrail-event-001",
            "eventName": "ConsoleLogin",
            "eventTime": "2026-12-24T10:00:00Z",
            "sourceIPAddress": "203.0.113.10",
            "userIdentity": {"principalId": "user-001"},
            "responseElements": {"ConsoleLogin": "Failure"},
        }
        second = {
            "eventID": "cloudtrail-event-002",
            "eventName": "ConsoleLogin",
            "eventTime": "2026-12-24T10:00:01Z",
            "sourceIPAddress": "203.0.113.11",
            "userIdentity": {"principalId": "user-002"},
            "responseElements": {"ConsoleLogin": "Failure"},
        }
        forward = ProviderAuditExportAdapter.parse_aws_cloudtrail({"Records": [first, second]})
        reverse = ProviderAuditExportAdapter.parse_aws_cloudtrail({"Records": [second, first]})
        forward_ids = {event["source_ip"]: event["event_id"] for event in forward["events"]}
        reverse_ids = {event["source_ip"]: event["event_id"] for event in reverse["events"]}
        self.assertEqual(forward_ids, reverse_ids)
        self.assertNotIn("cloudtrail-event-001", str(forward))
        self.assertNotIn("cloudtrail-event-002", str(forward))

    def test_entra_signins_pseudonymize_user_and_preserve_success_failure(self):
        export = {"value": [
            {
                "createdDateTime": "2026-12-24T10:00:00Z",
                "userId": "user-guid-001",
                "userPrincipalName": "alice@example.invalid",
                "ipAddress": "198.51.100.8",
                "status": {"errorCode": 0},
            },
            {
                "createdDateTime": "2026-12-24T10:00:01Z",
                "userId": "user-guid-002",
                "userPrincipalName": "bob@example.invalid",
                "ipAddress": "not-an-ip",
                "status": {"errorCode": 50126},
            },
        ]}
        result = ProviderAuditExportAdapter.parse_entra_signins(export)
        self.assertEqual(result["accepted"], 2)
        self.assertEqual([item["outcome"] for item in result["events"]],
                         ["success", "failure"])
        self.assertEqual(result["events"][0]["source"], "identity_provider")
        self.assertEqual(result["events"][0]["source_ip"], "198.51.100.8")
        self.assertIsNone(result["events"][1]["source_ip"])
        self.assertNotIn("alice", str(result))
        self.assertNotIn("bob", str(result))

    def test_entra_audit_maps_only_explicit_privilege_and_policy_actions(self):
        export = {"value": [
            {
                "activityDateTime": "2026-12-24T10:00:00Z",
                "activityDisplayName": "Add member to role",
                "result": "success",
                "initiatedBy": {"user": {
                    "id": "user-guid-003",
                    "userPrincipalName": "admin@example.invalid",
                }},
            },
            {
                "activityDateTime": "2026-12-24T10:00:01Z",
                "activityDisplayName": "Update conditional access policy",
                "result": "success",
                "initiatedBy": {"user": {"id": "user-guid-004"}},
            },
            {
                "activityDateTime": "2026-12-24T10:00:02Z",
                "activityDisplayName": "Read a user profile",
                "result": "success",
            },
        ]}
        result = ProviderAuditExportAdapter.parse_entra_audit(export)
        self.assertEqual(result["accepted"], 2)
        self.assertEqual([item["action"] for item in result["events"]],
                         ["role_granted", "access_policy_changed"])
        self.assertNotIn("admin@example.invalid", str(result))

    def test_provider_exports_are_bounded_and_fail_closed_on_bad_shapes(self):
        with self.assertRaises(ValueError):
            ProviderAuditExportAdapter.parse_aws_cloudtrail({"Records": "bad"})
        empty_export = ProviderAuditExportAdapter.parse_entra_signins({"value": []})
        self.assertEqual(empty_export["accepted"], 0)
        self.assertEqual(empty_export["events"], [])
        with self.assertRaises(ValueError):
            ProviderAuditExportAdapter.parse_entra_audit(b"x" * (5 * 1024 * 1024 + 1))
        records = [{
            "eventName": "ConsoleLogin",
            "eventTime": "2026-12-24T10:00:00Z",
            "userIdentity": {"principalId": f"user-{index}"},
            "responseElements": {"ConsoleLogin": "Failure"},
        } for index in range(125)]
        result = ProviderAuditExportAdapter.parse_aws_cloudtrail({"Records": records})
        self.assertEqual(result["accepted"], 100)
        self.assertEqual(result["rejected"], 25)

    def test_brain_integrates_entra_signins_into_password_spray_detection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            brain = AltronBrain(
                AltronPolicy(str(root / "policy.json")),
                str(root / "audit.jsonl"),
                str(root / "incidents.sqlite3"),
            )
            try:
                result = brain.analyze_provider_audit_export(
                    "entra", "signins", {"value": [{
                        "createdDateTime": f"2026-12-24T10:00:0{index}Z",
                        "userId": f"user-guid-{index}",
                        "userPrincipalName": f"user{index}@example.invalid",
                        "ipAddress": "203.0.113.77",
                        "status": {"errorCode": 50126},
                    } for index in range(5)]}
                )
                self.assertEqual(result["import"]["accepted"], 5)
                self.assertEqual(result["analysis"]["accepted"], 5)
                self.assertGreaterEqual(result["analysis"]["findings"], 1)
                self.assertEqual(result["authority"], "advisory_only")
                self.assertFalse(result["response_actions_performed"])
                findings = [
                    finding
                    for entry in result["analysis"]["results"]
                    if "result" in entry
                    for finding in entry["result"]["findings"]
                ]
                self.assertTrue(any(
                    item["rule_id"] == "ULTRON.IDENTITY.PASSWORD_SPRAY"
                    for item in findings
                ))
            finally:
                brain.close()

    def test_unknown_provider_or_export_kind_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            brain = AltronBrain(
                AltronPolicy(str(root / "policy.json")),
                str(root / "audit.jsonl"),
                str(root / "incidents.sqlite3"),
            )
            try:
                with self.assertRaises(ValueError):
                    brain.analyze_provider_audit_export("unknown", "signins", {})
            finally:
                brain.close()


if __name__ == "__main__":
    unittest.main()
