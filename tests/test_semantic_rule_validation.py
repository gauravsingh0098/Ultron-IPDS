import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from altron.semantic_rule_validation import (
    SemanticValidationError,
    validate_sigma_semantics,
    validate_yara_semantics,
    validate_suricata_semantics,
)

SIGMA = """title: Synthetic PowerShell fixture
id: 123e4567-e89b-12d3-a456-426614174000
status: test
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: powershell.exe
  condition: selection
"""

YARA = """rule harmless_fixture_marker {
  strings:
    $marker = "ULTRON_SEMANTIC_FIXTURE"
  condition:
    $marker
}
"""


class SigmaSemanticTests(unittest.TestCase):
    def test_positive_and_negative_fixture_pair(self):
        report = validate_sigma_semantics(
            SIGMA,
            [{"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"}],
            [{"Image": r"C:\Windows\System32\notepad.exe"}],
        )
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["false_positives"], 0)
        self.assertEqual(report["false_negatives"], 0)
        self.assertFalse(report["live_targets_contacted"])

    def test_false_positive_fails_semantic_gate(self):
        report = validate_sigma_semantics(
            SIGMA,
            [{"Image": "powershell.exe"}],
            [{"Image": "C:\\tools\\powershell.exe"}],
        )
        self.assertFalse(report["valid"])
        self.assertEqual(report["false_positives"], 1)

    def test_false_negative_fails_semantic_gate(self):
        report = validate_sigma_semantics(
            SIGMA,
            [{"Image": "cmd.exe"}],
            [{"Image": "notepad.exe"}],
        )
        self.assertFalse(report["valid"])
        self.assertEqual(report["false_negatives"], 1)

    def test_unsupported_conditions_and_modifiers_are_rejected(self):
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA.replace("condition: selection", "condition: selection or filter"),
                                     [{"Image": "powershell.exe"}], [{"Image": "notepad.exe"}])
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA.replace("Image|endswith", "Image|re"),
                                     [{"Image": "powershell.exe"}], [{"Image": "notepad.exe"}])

    def test_fixture_and_rule_bounds(self):
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA, [{"Image": "x"}] * 101, [{"Image": "y"}])
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA, [], [{"Image": "y"}])
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA + (" " * (64 * 1024)), [{"Image": "x"}], [{"Image": "y"}])


class NativeSemanticTests(unittest.TestCase):
    def test_yara_positive_negative_when_scanner_available(self):
        if not shutil.which("yara"):
            self.skipTest("YARA scanner is not installed")
        report = validate_yara_semantics(
            YARA, b"prefix ULTRON_SEMANTIC_FIXTURE suffix", b"ordinary benign fixture"
        )
        self.assertTrue(report["valid"], report)
        self.assertTrue(report["positive_hit"])
        self.assertFalse(report["negative_hit"])

    def test_yara_missing_engine_is_unavailable_not_pass(self):
        with patch("altron.semantic_rule_validation.shutil.which", return_value=None):
            report = validate_yara_semantics(YARA, b"ULTRON_SEMANTIC_FIXTURE", b"benign")
        self.assertFalse(report["valid"])
        self.assertFalse(report["available"])

    def test_suricata_refuses_outside_disposable_worker(self):
        with patch.dict(os.environ, {"ULTRON_NATIVE_VALIDATION_DISPOSABLE": "0"}):
            report = validate_suricata_semantics(
                'alert tcp any any -> any 443 (msg:"fixture"; content:"SAFE"; sid:900123; rev:1;)',
                b"not-a-live-pcap", b"not-a-live-pcap",
            )
        self.assertFalse(report["valid"])
        self.assertFalse(report["available"])
        self.assertFalse(report["deployment_performed"])


if __name__ == "__main__":
    unittest.main()
