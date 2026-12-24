import hashlib
import unittest
from unittest.mock import Mock

from scripts.validate_rule_candidate import build_report


class CandidateValidationCliTests(unittest.TestCase):
    def test_report_binds_result_to_exact_candidate_hash_without_storing_content(self):
        content = 'rule example { condition: true }'
        validator = Mock()
        validator.validate.return_value = {
            "valid": True,
            "available": True,
            "engine": "yara",
            "validator": "native",
            "native_engine_executed": True,
            "deployment_performed": False,
            "target_scanned": False,
            "malware_sample_executed": False,
        }

        report = build_report("yara", content, validator=validator)

        self.assertTrue(report["valid"])
        self.assertEqual(report["candidate_sha256"], hashlib.sha256(content.encode()).hexdigest())
        self.assertEqual(report["candidate_bytes"], len(content.encode()))
        self.assertNotIn(content, str(report))
        self.assertFalse(report["deployment_performed"])
        self.assertFalse(report["target_scanned"])
        self.assertFalse(report["malware_sample_executed"])

    def test_unavailable_or_invalid_native_result_fails_closed(self):
        validator = Mock()
        validator.validate.return_value = {
            "valid": True,
            "available": False,
            "error": "validator unavailable",
        }
        report = build_report("sigma", "title: test", validator=validator)
        self.assertFalse(report["valid"])

    def test_validator_exception_becomes_failure_report(self):
        validator = Mock()
        validator.validate.side_effect = RuntimeError("native parser error")
        report = build_report("suricata", "alert tcp any any -> any any (sid:1;)", validator=validator)
        self.assertFalse(report["valid"])
        self.assertIn("RuntimeError", report["validation"]["error"])
        self.assertFalse(report["validation"]["deployment_performed"])


if __name__ == "__main__":
    unittest.main()
