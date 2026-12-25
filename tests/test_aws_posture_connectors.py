import unittest
from datetime import datetime, timedelta, timezone

from src.altron.aws_posture_connectors import (
    AWSSecurityHubConnector,
    AWSConfigPostureConnector,
)


class FakeSecurityHub:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get_findings(self, **kwargs):
        self.calls.append(kwargs)
        return self.responses.pop(0)


class FakeConfig:
    def __init__(self, summary):
        self.summary = summary
        self.calls = 0

    def get_compliance_summary_by_config_rule(self):
        self.calls += 1
        return {"ComplianceSummary": self.summary}


class FakeBrain:
    def __init__(self):
        self.events = None

    def analyze_telemetry_batch(self, events):
        self.events = events
        return {"accepted": len(events), "findings": 1, "rejected": 0}


class AWSSecurityHubConnectorTests(unittest.TestCase):
    def setUp(self):
        self.end = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.start = self.end - timedelta(hours=1)

    def test_maps_cve_findings_to_pseudonymous_vulnerability_events(self):
        client = FakeSecurityHub([{
            "Findings": [{
                "Id": "arn:aws:securityhub:ap-south-1:123456789012:finding/private-id",
                "UpdatedAt": self.end.isoformat(),
                "Resources": [{"Id": "arn:aws:ec2:ap-south-1:123456789012:instance/i-private"}],
                "Vulnerabilities": [{
                    "VulnerabilityId": "CVE-2025-12345",
                    "Cvss": {"BaseScore": 8.5},
                    "ExploitAvailable": True,
                }],
            }]
        }])
        result = AWSSecurityHubConnector(client).collect(
            start_time=self.start, end_time=self.end
        )
        self.assertEqual(result["accepted"], 1)
        event = result["events"][0]
        self.assertEqual(event["event_type"], "vulnerability")
        self.assertEqual(event["cve"], "CVE-2025-12345")
        self.assertEqual(event["cvss"], 8.5)
        self.assertEqual(event["source"], "vulnerability_feed")
        self.assertFalse(event["known_exploited"])
        self.assertNotIn("123456789012", str(event))
        self.assertFalse(result["raw_records_retained"])
        self.assertFalse(result["response_actions_performed"])
        self.assertEqual(client.calls[0]["MaxResults"], 100)
        self.assertIn("UpdatedAt", client.calls[0]["Filters"])

    def test_bounds_pagination_and_marks_truncation(self):
        client = FakeSecurityHub([
            {"Findings": [], "NextToken": "next-1"},
            {"Findings": [], "NextToken": "next-2"},
        ])
        result = AWSSecurityHubConnector(client, max_pages=2).collect(
            start_time=self.start, end_time=self.end
        )
        self.assertEqual(result["pages_read"], 2)
        self.assertTrue(result["truncated"])
        self.assertEqual(client.calls[1]["NextToken"], "next-1")

    def test_rejects_invalid_time_windows_and_page_limits(self):
        with self.assertRaises(ValueError):
            AWSSecurityHubConnector(FakeSecurityHub([]), max_pages=6)
        with self.assertRaises(ValueError):
            AWSSecurityHubConnector(FakeSecurityHub([])).collect(
                start_time=self.end, end_time=self.start
            )

    def test_analyze_hands_only_normalized_events_to_brain(self):
        client = FakeSecurityHub([{
            "Findings": [{
                "Id": "finding-1",
                "UpdatedAt": self.end.isoformat(),
                "Resources": [{"Id": "resource-1"}],
                "Vulnerabilities": [{"VulnerabilityId": "CVE-2024-1234", "Cvss": {"BaseScore": 5.0}}],
            }]
        }])
        brain = FakeBrain()
        result = AWSSecurityHubConnector(client).analyze(
            brain, start_time=self.start, end_time=self.end
        )
        self.assertEqual(result["analysis"]["accepted"], 1)
        self.assertEqual(len(brain.events), 1)
        self.assertNotIn("events", result["collection"])


class AWSConfigPostureConnectorTests(unittest.TestCase):
    def test_maps_rule_compliance_summary_to_posture_event(self):
        client = FakeConfig({
            "ComplianceSummaryTimestamp": datetime.now(timezone.utc),
            "ComplianceSummaryByConfigRule": {
                "CompliantRuleCount": {"CappedCount": 80, "CapExceeded": False},
                "NonCompliantRuleCount": {"CappedCount": 20, "CapExceeded": False},
                "InsufficientDataRuleCount": {"CappedCount": 3, "CapExceeded": False},
                "NotApplicableRuleCount": {"CappedCount": 2, "CapExceeded": False},
            },
        })
        result = AWSConfigPostureConnector(client, region_name="ap-south-1").collect()
        self.assertEqual(result["accepted"], 1)
        event = result["events"][0]
        self.assertEqual(event["event_type"], "posture")
        self.assertEqual(event["posture_score"], 80)
        self.assertEqual(event["failed_controls"], 20)
        self.assertEqual(event["source"], "cloud_audit")
        self.assertFalse(result["raw_records_retained"])
        self.assertFalse(result["response_actions_performed"])
        self.assertEqual(client.calls, 1)

    def test_withholds_posture_score_when_aws_counts_are_capped(self):
        client = FakeConfig({
            "ComplianceSummaryTimestamp": datetime.now(timezone.utc),
            "ComplianceSummaryByConfigRule": {
                "CompliantRuleCount": {"CappedCount": 1000, "CapExceeded": True},
                "NonCompliantRuleCount": {"CappedCount": 5, "CapExceeded": False},
            },
        })
        result = AWSConfigPostureConnector(client).collect()
        self.assertEqual(result["accepted"], 0)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["events"], [])

    def test_analyze_hands_posture_event_to_brain(self):
        client = FakeConfig({
            "ComplianceSummaryTimestamp": datetime.now(timezone.utc),
            "ComplianceSummaryByConfigRule": {
                "CompliantRuleCount": {"CappedCount": 9, "CapExceeded": False},
                "NonCompliantRuleCount": {"CappedCount": 1, "CapExceeded": False},
            },
        })
        brain = FakeBrain()
        result = AWSConfigPostureConnector(client).analyze(brain)
        self.assertEqual(result["analysis"]["accepted"], 1)
        self.assertEqual(brain.events[0]["posture_score"], 90)


if __name__ == "__main__":
    unittest.main()
