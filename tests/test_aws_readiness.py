import sys
import types
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from scripts.check_aws_readiness import run_readiness_check


class FakeClient:
    def __init__(self, response=None, error=None):
        self.response = response or {}
        self.error = error
        self.calls = []

    def _call(self, name, **kwargs):
        self.calls.append((name, kwargs))
        if self.error:
            raise self.error
        return self.response

    def get_caller_identity(self, **kwargs):
        return self._call("get_caller_identity", **kwargs)

    def lookup_events(self, **kwargs):
        return self._call("lookup_events", **kwargs)

    def get_findings(self, **kwargs):
        return self._call("get_findings", **kwargs)

    def list_findings(self, **kwargs):
        return self._call("list_findings", **kwargs)

    def get_compliance_summary_by_config_rule(self, **kwargs):
        return self._call("get_compliance_summary_by_config_rule", **kwargs)


class FakeSession:
    def __init__(self, clients):
        self.clients = clients
        self.requests = []

    def client(self, name, **kwargs):
        self.requests.append((name, kwargs))
        return self.clients[name]


class FakeAWSClientError(Exception):
    response = {"Error": {"Code": "AccessDeniedException", "Message": "private detail"}}


class AWSReadinessTests(unittest.TestCase):
    def _botocore_modules(self):
        config_module = types.ModuleType("botocore.config")

        class Config:
            def __init__(self, **kwargs):
                self.options = kwargs

        config_module.Config = Config
        package = types.ModuleType("botocore")
        package.config = config_module
        return {"botocore": package, "botocore.config": config_module}

    def test_readiness_probe_is_bounded_read_only_and_sanitizes_identity(self):
        clients = {
            "sts": FakeClient({"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:role/ultron-readonly"}),
            "cloudtrail": FakeClient({"Events": []}),
            "securityhub": FakeClient({"Findings": []}),
            "inspector2": FakeClient({"findings": []}),
            "config": FakeClient({"ComplianceSummary": {}}),
        }
        session = FakeSession(clients)
        now = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
        with patch.dict(sys.modules, self._botocore_modules()):
            report = run_readiness_check(session, "ap-south-1", now=now)

        self.assertTrue(report["identity"]["authenticated"])
        self.assertEqual(report["identity"]["principal_type"], "role")
        self.assertNotIn("123456789012", str(report))
        self.assertNotIn("ultron-readonly", str(report))
        self.assertTrue(all(item["status"] == "accessible" for item in report["services"].values()))
        self.assertTrue(report["read_only"])
        self.assertFalse(report["services_enabled_or_modified"])
        self.assertFalse(report["findings_persisted_or_emitted"])
        self.assertEqual(report["max_results_per_service_probe"], 1)

        cloudtrail_call = clients["cloudtrail"].calls[0][1]
        self.assertEqual(cloudtrail_call["MaxResults"], 1)
        self.assertEqual((cloudtrail_call["EndTime"] - cloudtrail_call["StartTime"]).total_seconds(), 300)
        self.assertEqual(clients["securityhub"].calls[0][1]["MaxResults"], 1)
        self.assertEqual(clients["inspector2"].calls[0][1]["maxResults"], 1)

    def test_service_errors_are_sanitized_to_error_codes(self):
        clients = {
            "sts": FakeClient({"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/read-only"}),
            "cloudtrail": FakeClient({"Events": []}),
            "securityhub": FakeClient(error=FakeAWSClientError()),
            "inspector2": FakeClient({"findings": []}),
            "config": FakeClient({"ComplianceSummary": {}}),
        }
        with patch.dict(sys.modules, self._botocore_modules()):
            report = run_readiness_check(FakeSession(clients), "ap-south-1")
        self.assertEqual(report["services"]["security_hub"]["status"], "unavailable_or_denied")
        self.assertEqual(report["services"]["security_hub"]["error_code"], "AccessDeniedException")
        self.assertNotIn("private detail", str(report))
        self.assertNotIn("123456789012", str(report))

    def test_invalid_region_is_rejected_before_any_api_call(self):
        session = FakeSession({})
        with self.assertRaises(ValueError):
            run_readiness_check(session, "not-a-region")
        self.assertEqual(session.requests, [])

    def test_naive_clock_is_rejected(self):
        with patch.dict(sys.modules, self._botocore_modules()):
            with self.assertRaises(ValueError):
                run_readiness_check(FakeSession({}), "ap-south-1",
                                    now=datetime(2026, 12, 25, 10, 0))


if __name__ == "__main__":
    unittest.main()
