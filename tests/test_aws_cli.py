import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from scripts import collect_aws_posture, run_aws_cloudtrail


class FakeBrain:
    def __init__(self, policy=None):
        self.policy = policy
        self.events = []

    def analyze_telemetry_batch(self, events):
        self.events.extend(events)
        return {
            "accepted": len(events), "findings": 0, "rejected": 0,
            "results": [
                {"index": index, "result": {"event_id": event.get("event_id"), "host_id": "pseudonymous-host"}}
                for index, event in enumerate(events)
            ],
        }


class FakeCloudTrailWorker:
    def __init__(self, connector, brain, **kwargs):
        self.connector = connector
        self.brain = brain
        self.kwargs = kwargs
        self.stopped = False

    def collect_once(self):
        return {
            "collection": {
                "provider": "aws_cloudtrail", "collection_mode": "live_read_only_api",
                "pages_read": 1, "accepted": 0, "rejected": 0, "truncated": False,
            },
            "analysis": {"accepted": 0, "findings": 0, "rejected": 0},
        }

    def stop(self, timeout_seconds=25):
        self.stopped = True
        return {"running": False, "stop_timed_out": False}


class FakeSecurityHub:
    def collect(self, **kwargs):
        return {
            "pages_read": 1, "accepted": 1, "rejected": 0, "truncated": False,
            "known_exploited_enrichment": False,
            "events": [{"event_id": "event-1", "event_type": "vulnerability"}],
        }


class FakeInspector:
    def collect(self, **kwargs):
        return {
            "pages_read": 1, "accepted": 1, "rejected": 0, "truncated": False,
            "finding_type": "PACKAGE_VULNERABILITY",
            "known_exploited_source": "exploitabilityDetails.lastKnownExploitAt",
            "events": [{"event_id": "event-3", "event_type": "vulnerability"}],
        }


class FakeConfig:
    def collect(self):
        return {
            "accepted": 1, "compliant_rules": 9, "noncompliant_rules": 1,
            "insufficient_data_rules": 0, "not_applicable_rules": 0,
            "truncated": False, "reason": "",
            "events": [{"event_id": "event-2", "event_type": "posture"}],
        }


class AWSCommandTests(unittest.TestCase):
    def test_cloudtrail_once_command_uses_temp_policy_and_stops_worker(self):
        output = io.StringIO()
        with patch.object(
            run_aws_cloudtrail.AWSCloudTrailConnector,
            "from_default_credentials", return_value=object(),
        ), patch.object(run_aws_cloudtrail, "AltronBrain", FakeBrain), patch.object(
            run_aws_cloudtrail, "AWSCloudTrailPollingWorker", FakeCloudTrailWorker,
        ), redirect_stdout(output):
            result = run_aws_cloudtrail.main([
                "--region", "ap-south-1", "--once",
            ])
        self.assertEqual(result, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["provider"], "aws_cloudtrail")
        self.assertFalse(report["response_actions_performed"])
        self.assertFalse(report["raw_records_retained"])

    def test_posture_command_combines_only_normalized_source_events(self):
        output = io.StringIO()
        fake_brain = FakeBrain()
        with patch.object(collect_aws_posture, "AltronBrain", lambda policy=None: fake_brain), patch.object(
            collect_aws_posture.AWSSecurityHubConnector,
            "from_default_credentials", return_value=FakeSecurityHub(),
        ), patch.object(
            collect_aws_posture.AWSConfigPostureConnector,
            "from_default_credentials", return_value=FakeConfig(),
        ), patch.object(
            collect_aws_posture.AWSInspectorConnector,
            "from_default_credentials", return_value=FakeInspector(),
        ), redirect_stdout(output):
            result = collect_aws_posture.main(["--region", "ap-south-1"])
        self.assertEqual(result, 0)
        self.assertEqual(len(fake_brain.events), 3)
        report = json.loads(output.getvalue())
        self.assertEqual(report["normalized_events_submitted"], 3)
        self.assertFalse(report["response_actions_performed"])
        self.assertNotIn("events", report)
        self.assertNotIn("results", report["analysis"])
        self.assertNotIn("event-1", output.getvalue())

    def test_posture_command_reports_partial_provider_failure(self):
        output = io.StringIO()
        with patch.object(collect_aws_posture, "AltronBrain", FakeBrain), patch.object(
            collect_aws_posture.AWSSecurityHubConnector,
            "from_default_credentials", side_effect=RuntimeError("secret detail must not leak"),
        ), patch.object(
            collect_aws_posture.AWSConfigPostureConnector,
            "from_default_credentials", return_value=FakeConfig(),
        ), redirect_stdout(output):
            result = collect_aws_posture.main(["--region", "ap-south-1", "--skip-inspector"])
        self.assertEqual(result, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["source_errors"]["security_hub"], "RuntimeError")
        self.assertNotIn("secret detail", output.getvalue())
        self.assertEqual(report["normalized_events_submitted"], 1)


if __name__ == "__main__":
    unittest.main()
