import json
import unittest
from datetime import datetime, timedelta, timezone

from src.altron.aws_cloud_connector import AWSCloudTrailConnector


class FakeCloudTrail:
    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = []

    def lookup_events(self, **kwargs):
        self.calls.append(kwargs)
        return self.pages.pop(0)


def cloud_event(name="ConsoleLogin", source="signin.amazonaws.com"):
    return {
        "eventName": name, "eventSource": source,
        "eventTime": "2026-12-24T10:00:00Z",
        "sourceIPAddress": "203.0.113.20",
        "userIdentity": {"arn": "arn:aws:iam::123456789012:user/alice"},
        "responseElements": {"ConsoleLogin": "Failure"},
    }


class AWSCloudTrailConnectorTests(unittest.TestCase):
    def setUp(self):
        self.end = datetime.now(timezone.utc) - timedelta(minutes=1)
        self.start = self.end - timedelta(hours=1)

    def test_collects_and_normalizes_allowlisted_cloudtrail_events(self):
        client = FakeCloudTrail([{"Events": [
            {"CloudTrailEvent": json.dumps(cloud_event())},
            {"CloudTrailEvent": json.dumps(cloud_event("DeleteTrail", "cloudtrail.amazonaws.com"))},
        ]}])
        result = AWSCloudTrailConnector(client).collect(start_time=self.start, end_time=self.end)
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["events"][0]["event_type"], "authentication")
        self.assertEqual(result["events"][0]["outcome"], "failure")
        self.assertNotIn("alice", str(result))
        self.assertNotIn("123456789012", str(result))
        self.assertTrue(result["api_calls_performed"])
        self.assertFalse(result["raw_records_retained"])
        self.assertFalse(result["response_actions_performed"])
        self.assertEqual(client.calls[0]["MaxResults"], 50)

    def test_paginates_only_to_configured_bound(self):
        client = FakeCloudTrail([
            {"Events": [], "NextToken": "page-2"},
            {"Events": [], "NextToken": "page-3"},
            {"Events": [], "NextToken": "page-4"},
        ])
        result = AWSCloudTrailConnector(client, max_pages=2).collect(
            start_time=self.start, end_time=self.end
        )
        self.assertEqual(result["pages_read"], 2)
        self.assertTrue(result["truncated"])
        self.assertEqual(len(client.calls), 2)

    def test_rejects_naive_or_excessive_time_windows(self):
        connector = AWSCloudTrailConnector(FakeCloudTrail([]))
        with self.assertRaises(ValueError):
            connector.collect(start_time=datetime.now(), end_time=datetime.now())
        with self.assertRaises(ValueError):
            connector.collect(start_time=self.end - timedelta(days=91), end_time=self.end)

    def test_rejects_unsafe_lookup_attributes(self):
        connector = AWSCloudTrailConnector(FakeCloudTrail([]))
        with self.assertRaises(ValueError):
            connector.collect(
                start_time=self.start, end_time=self.end,
                lookup_attributes=[
                    {"AttributeKey": "EventName", "AttributeValue": "x"},
                    {"AttributeKey": "Username", "AttributeValue": "y"},
                ],
            )
        with self.assertRaises(ValueError):
            connector.collect(
                start_time=self.start, end_time=self.end,
                lookup_attributes=[{"AttributeKey": "EventName", "AttributeValue": "x;*"}],
            )

    def test_rejects_unbounded_page_configuration(self):
        with self.assertRaises(ValueError):
            AWSCloudTrailConnector(FakeCloudTrail([]), max_pages=99)

    def test_analyze_uses_existing_advisory_brain_without_response_actions(self):
        class Brain:
            def __init__(self):
                self.received = None

            def analyze_telemetry_batch(self, events):
                self.received = events
                return {"accepted": len(events), "findings": 0, "authority": "advisory_only"}

        brain = Brain()
        connector = AWSCloudTrailConnector(FakeCloudTrail([{"Events": [
            {"CloudTrailEvent": json.dumps(cloud_event())}
        ]}]))
        result = connector.analyze(brain, start_time=self.start, end_time=self.end)
        self.assertEqual(len(brain.received), 1)
        self.assertEqual(result["analysis"]["accepted"], 1)
        self.assertFalse(result["response_actions_performed"])


if __name__ == "__main__":
    unittest.main()
