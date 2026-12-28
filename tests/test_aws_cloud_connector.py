import json
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

from src.altron.aws_cloud_connector import AWSCloudTrailConnector, AWSCloudTrailPollingWorker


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




class AWSCloudTrailPollingWorkerTests(unittest.TestCase):
    def test_collect_once_uses_bounded_initial_and_overlapping_windows(self):
        base = datetime.now(timezone.utc) - timedelta(hours=2)
        clock_value = [base]
        client = FakeCloudTrail([{"Events": []}, {"Events": []}])
        connector = AWSCloudTrailConnector(client)
        class Brain:
            def analyze_telemetry_batch(self, events):
                return {"accepted": len(events), "findings": 0}
        worker = AWSCloudTrailPollingWorker(
            connector, Brain(), interval_seconds=60,
            initial_lookback_minutes=5, overlap_seconds=60,
            clock=lambda: clock_value[0],
        )
        first = worker.collect_once()
        self.assertEqual(first["collection"]["pages_read"], 1)
        self.assertEqual(client.calls[0]["StartTime"], base - timedelta(minutes=6))
        self.assertEqual(client.calls[0]["EndTime"], base - timedelta(minutes=1))
        clock_value[0] += timedelta(minutes=10)
        worker.collect_once()
        self.assertEqual(
            client.calls[1]["StartTime"],
            client.calls[0]["EndTime"] - timedelta(seconds=60),
        )
        status = worker.status()
        self.assertEqual(status["collections"], 2)
        self.assertEqual(status["last_success_age_seconds"], 0)
        self.assertEqual(status["freshness_limit_seconds"], 120)
        self.assertEqual(status["last_attempt_at"], status["last_success_at"])
        self.assertFalse(status["credentials_persisted"])
        self.assertFalse(status["raw_records_persisted"])

    def test_worker_is_opt_in_idempotent_and_stops_cleanly(self):
        client = FakeCloudTrail([{"Events": []} for _ in range(10)])
        connector = AWSCloudTrailConnector(client)
        class Brain:
            def analyze_telemetry_batch(self, events):
                return {"accepted": len(events), "findings": 0}
        worker = AWSCloudTrailPollingWorker(connector, Brain(), interval_seconds=60)
        self.assertFalse(worker.status()["running"])
        started = worker.start()
        self.assertTrue(started["running"])
        self.assertTrue(worker.start()["running"])
        import time
        deadline = time.monotonic() + 3
        while worker.status()["collections"] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertGreaterEqual(worker.status()["collections"], 1)
        stopped = worker.stop(timeout_seconds=5)
        self.assertFalse(stopped["running"])
        self.assertFalse(stopped["stop_timed_out"])

    def test_worker_reports_degraded_health_without_leaking_provider_errors(self):
        attempted = threading.Event()

        class FailingCloudTrail:
            def lookup_events(self, **kwargs):
                attempted.set()
                raise RuntimeError("private AWS account or resource details")

        class Brain:
            def analyze_telemetry_batch(self, events):
                return {}

        connector = AWSCloudTrailConnector(FailingCloudTrail())
        worker = AWSCloudTrailPollingWorker(connector, Brain(), interval_seconds=60)
        worker.start()
        self.assertTrue(attempted.wait(2))
        deadline = time.monotonic() + 2
        while worker.status()["failures"] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        status = worker.status()
        self.assertTrue(status["running"])
        self.assertEqual(status["health_state"], "degraded")
        self.assertEqual(status["consecutive_failures"], 1)
        self.assertEqual(status["last_error_type"], "RuntimeError")
        self.assertNotIn("private AWS account or resource details", str(status))
        worker.stop(timeout_seconds=2)

    def test_worker_rejects_unbounded_intervals_and_lookbacks(self):
        connector = AWSCloudTrailConnector(FakeCloudTrail([]))
        class Brain:
            def analyze_telemetry_batch(self, events):
                return {}
        for kwargs in (
            {"interval_seconds": 1},
            {"interval_seconds": 3601},
            {"initial_lookback_minutes": 1441},
            {"overlap_seconds": 601},
        ):
            with self.assertRaises(ValueError):
                AWSCloudTrailPollingWorker(connector, Brain(), **kwargs)

    def test_worker_rejects_naive_polling_clock(self):
        connector = AWSCloudTrailConnector(FakeCloudTrail([]))
        class Brain:
            def analyze_telemetry_batch(self, events):
                return {}
        worker = AWSCloudTrailPollingWorker(
            connector, Brain(), clock=lambda: datetime(2026, 12, 25, 10, 0)
        )
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            worker.collect_once()


if __name__ == "__main__":
    unittest.main()
