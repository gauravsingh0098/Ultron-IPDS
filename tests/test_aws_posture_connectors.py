import unittest
from datetime import datetime, timedelta, timezone

from src.altron.aws_posture_connectors import (
    AWSSecurityHubConnector,
    AWSConfigPostureConnector,
    AWSInspectorConnector,
    merge_aws_vulnerability_events,
)


class FakeSecurityHub:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get_findings(self, **kwargs):
        self.calls.append(kwargs)
        return self.responses.pop(0)



class FakeInspector:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def list_findings(self, **kwargs):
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





class AWSVulnerabilityEventMergeTests(unittest.TestCase):
    def test_merges_duplicate_provider_observations_without_losing_exploit_signal(self):
        events = [
            {
                "event_id": "shared-vulnerability",
                "event_type": "vulnerability",
                "cvss": 7.2,
                "known_exploited": False,
                "internet_exposed": False,
                "observed_at": "2026-12-24T10:00:00+00:00",
                "parse_quality": 90,
            },
            {
                "event_id": "shared-vulnerability",
                "event_type": "vulnerability",
                "cvss": 8.1,
                "known_exploited": True,
                "internet_exposed": False,
                "observed_at": "2026-12-24T11:00:00+00:00",
                "parse_quality": 95,
            },
            {"event_id": "posture-1", "event_type": "posture", "posture_score": 90},
        ]
        merged = merge_aws_vulnerability_events(events)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["cvss"], 8.1)
        self.assertTrue(merged[0]["known_exploited"])
        self.assertEqual(merged[0]["observed_at"], "2026-12-24T11:00:00+00:00")
        self.assertEqual(merged[1]["event_type"], "posture")

class AWSInspectorConnectorTests(unittest.TestCase):
    def setUp(self):
        self.end = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.start = self.end - timedelta(hours=1)

    def test_maps_inspector_package_vulnerability_and_exploit_evidence(self):
        resource = "arn:aws:ec2:ap-south-1:123456789012:instance/i-private"
        client = FakeInspector([{
            "findings": [{
                "findingArn": "arn:aws:inspector2:ap-south-1:123456789012:finding/" + "a" * 32,
                "updatedAt": self.end,
                "lastObservedAt": self.end,
                "exploitAvailable": "YES",
                "exploitabilityDetails": {"lastKnownExploitAt": self.end.timestamp()},
                "packageVulnerabilityDetails": {
                    "vulnerabilityId": "CVE-2025-12345",
                    "cvss": [{"baseScore": 8.9, "version": "3.1"}],
                },
                "resources": [{"id": resource, "type": "AWS_EC2_INSTANCE"}],
                "awsAccountId": "123456789012",
            }]
        }])
        result = AWSInspectorConnector(client).collect(
            start_time=self.start, end_time=self.end
        )
        self.assertEqual(result["provider"], "aws_inspector2")
        self.assertEqual(result["accepted"], 1)
        event = result["events"][0]
        self.assertEqual(event["cve"], "CVE-2025-12345")
        self.assertEqual(event["cvss"], 8.9)
        self.assertTrue(event["known_exploited"])
        self.assertFalse(event["internet_exposed"])
        self.assertNotIn("123456789012", str(event))
        self.assertEqual(client.calls[0]["maxResults"], 100)
        self.assertEqual(
            client.calls[0]["filterCriteria"]["findingType"][0]["value"],
            "PACKAGE_VULNERABILITY",
        )
        updated_at = client.calls[0]["filterCriteria"]["updatedAt"][0]
        self.assertEqual(updated_at["startInclusive"], self.start)
        self.assertEqual(updated_at["endInclusive"], self.end)
        self.assertIsInstance(updated_at["startInclusive"], datetime)
        self.assertIsInstance(updated_at["endInclusive"], datetime)
        self.assertFalse(result["raw_records_retained"])
        self.assertFalse(result["response_actions_performed"])

    def test_exploit_available_alone_is_not_reported_as_known_exploited(self):
        client = FakeInspector([{
            "findings": [{
                "findingArn": "arn:aws:inspector2:region:account:finding/" + "b" * 32,
                "updatedAt": self.end,
                "exploitAvailable": "YES",
                "packageVulnerabilityDetails": {
                    "vulnerabilityId": "CVE-2024-1234",
                    "cvss": [],
                },
                "resources": [{"id": "resource-2"}],
            }]
        }])
        result = AWSInspectorConnector(client).collect(
            start_time=self.start, end_time=self.end
        )
        self.assertFalse(result["events"][0]["known_exploited"])

    def test_inspector_and_security_hub_share_vulnerability_event_identity(self):
        resource = "arn:aws:ec2:ap-south-1:123456789012:instance/i-shared"
        security = AWSSecurityHubConnector(FakeSecurityHub([{
            "Findings": [{
                "Id": "security-hub-finding",
                "UpdatedAt": self.end.isoformat(),
                "Resources": [{"Id": resource}],
                "Vulnerabilities": [{
                    "VulnerabilityId": "CVE-2024-1234",
                    "Cvss": {"BaseScore": 7.5},
                }],
            }]
        }])).collect(start_time=self.start, end_time=self.end)
        inspector = AWSInspectorConnector(FakeInspector([{
            "findings": [{
                "findingArn": "inspector-finding",
                "updatedAt": self.end,
                "packageVulnerabilityDetails": {
                    "vulnerabilityId": "CVE-2024-1234",
                    "cvss": [{"baseScore": 7.5}],
                },
                "resources": [{"id": resource}],
            }]
        }])).collect(start_time=self.start, end_time=self.end)
        self.assertEqual(
            security["events"][0]["event_id"],
            inspector["events"][0]["event_id"],
        )

    def test_inspector_pagination_is_bounded(self):
        client = FakeInspector([
            {"findings": [], "nextToken": "next-1"},
            {"findings": [], "nextToken": "next-2"},
        ])
        result = AWSInspectorConnector(client, max_pages=2).collect(
            start_time=self.start, end_time=self.end
        )
        self.assertEqual(result["pages_read"], 2)
        self.assertTrue(result["truncated"])
        self.assertEqual(client.calls[1]["nextToken"], "next-1")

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
