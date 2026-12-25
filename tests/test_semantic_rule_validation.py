import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from scapy.all import Ether, IP, TCP, Raw, wrpcap
except ImportError:
    Ether = IP = TCP = Raw = wrpcap = None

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


    def test_sigma_supports_nested_json_fields_and_literal_dotted_keys(self):
        rule = SIGMA.replace(
            "Image|endswith: powershell.exe",
            "process.executable|endswith: powershell.exe",
        )
        report = validate_sigma_semantics(
            rule,
            [{"process": {"executable": r"C:\\Windows\\System32\\powershell.exe"}}],
            [{"process": {"executable": r"C:\\Windows\\System32\\notepad.exe"}}],
        )
        self.assertTrue(report["valid"], report)

        report = validate_sigma_semantics(
            rule,
            [{"process.executable": "powershell.exe"}],
            [{"process.executable": "notepad.exe"}],
        )
        self.assertTrue(report["valid"], report)

    def test_sigma_cased_modifier_enforces_case_sensitive_matching(self):
        rule = SIGMA.replace(
            "Image|endswith: powershell.exe",
            "Image|endswith|cased: PowerShell.exe",
        )
        report = validate_sigma_semantics(
            rule,
            [{"Image": r"C:\\Windows\\System32\\PowerShell.exe"}],
            [{"Image": r"C:\\Windows\\System32\\powershell.exe"}],
        )
        self.assertTrue(report["valid"], report)

    def test_sigma_windash_matches_windows_dash_variants(self):
        rule = SIGMA.replace(
            "Image|endswith: powershell.exe",
            "CommandLine|windash|contains: -enc",
        )
        report = validate_sigma_semantics(
            rule,
            [{"CommandLine": "powershell.exe /enc secret"}],
            [{"CommandLine": "powershell.exe -nop"}],
        )
        self.assertTrue(report["valid"], report)

        report = validate_sigma_semantics(
            rule,
            [{"CommandLine": "powershell.exe —enc secret"}],
            [{"CommandLine": "powershell.exe -nop"}],
        )
        self.assertTrue(report["valid"], report)

    def test_sigma_windash_rejects_unsupported_all_combination(self):
        rule = SIGMA.replace(
            "Image|endswith: powershell.exe",
            "CommandLine|windash|all: [-enc, -nop]",
        )
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(
                rule,
                [{"CommandLine": "powershell.exe /enc"}],
                [{"CommandLine": "powershell.exe -nop"}],
            )

        exists_rule = SIGMA.replace(
            "Image|endswith: powershell.exe",
            "CommandLine|windash|exists: true",
        )
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(
                exists_rule,
                [{"CommandLine": "powershell.exe"}],
                [{"CommandLine": "cmd.exe"}],
            )

    def test_sigma_exists_modifier_resolves_nested_fields(self):
        rule = SIGMA.replace(
            "Image|endswith: powershell.exe",
            "process.executable|exists: true",
        )
        report = validate_sigma_semantics(
            rule,
            [{"process": {"executable": "powershell.exe"}}],
            [{"process": {"name": "notepad.exe"}}],
        )
        self.assertTrue(report["valid"], report)

    def test_sigma_all_modifier_requires_every_value(self):
        rule = SIGMA.replace("Image|endswith: powershell.exe", 'CommandLine|contains|all: ["-nop", "-enc"]')
        report = validate_sigma_semantics(
            rule,
            [{"CommandLine": "powershell.exe -nop -enc Zm9v"}],
            [{"CommandLine": "powershell.exe -nop"}],
        )
        self.assertTrue(report["valid"], report)


    def test_boolean_condition_with_multiple_selectors_and_not(self):
        rule = SIGMA.replace(
            "  condition: selection",
            "  filter_system:\n    User: SYSTEM\n  condition: selection and not filter_system",
        )
        report = validate_sigma_semantics(
            rule,
            [{"Image": "powershell.exe", "User": "analyst"}],
            [
                {"Image": "notepad.exe", "User": "analyst"},
                {"Image": "powershell.exe", "User": "SYSTEM"},
            ],
        )
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["positive_hits"], 1)
        self.assertEqual(report["negative_hits"], 0)

    def test_boolean_condition_supports_or_and_parentheses(self):
        rule = SIGMA.replace(
            "  selection:\n    Image|endswith: powershell.exe\n  condition: selection",
            "  selection_one:\n    Image|endswith: powershell.exe\n"
            "  selection_two:\n    Image|endswith: cmd.exe\n"
            "  filter_system:\n    User: SYSTEM\n"
            "  condition: (selection_one or selection_two) and not filter_system",
        )
        report = validate_sigma_semantics(
            rule,
            [
                {"Image": "powershell.exe", "User": "analyst"},
                {"Image": "cmd.exe", "User": "analyst"},
            ],
            [
                {"Image": "notepad.exe", "User": "analyst"},
                {"Image": "powershell.exe", "User": "SYSTEM"},
            ],
        )
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["positive_hits"], 2)
        self.assertEqual(report["negative_hits"], 0)


    def test_sigma_selector_quantifiers_all_of_and_n_of(self):
        rule = SIGMA.replace(
            "  selection:\n    Image|endswith: powershell.exe\n  condition: selection",
            "  selection_one:\n    Image|endswith: powershell.exe\n"
            "  selection_two:\n    User: SYSTEM\n"
            "  condition: all of selection*",
        )
        report = validate_sigma_semantics(
            rule,
            [{"Image": "powershell.exe", "User": "SYSTEM"}],
            [
                {"Image": "powershell.exe", "User": "analyst"},
                {"Image": "notepad.exe", "User": "SYSTEM"},
            ],
        )
        self.assertTrue(report["valid"], report)
        rule = rule.replace("all of selection*", "2 of selection*")
        report = validate_sigma_semantics(
            rule,
            [{"Image": "powershell.exe", "User": "SYSTEM"}],
            [{"Image": "powershell.exe", "User": "analyst"}],
        )
        self.assertTrue(report["valid"], report)

    def test_sigma_quantifier_them_and_invalid_threshold(self):
        rule = SIGMA.replace(
            "  selection:\n    Image|endswith: powershell.exe\n  condition: selection",
            "  selection:\n    Image|endswith: powershell.exe\n"
            "  filter_system:\n    User: SYSTEM\n"
            "  condition: 1 of them",
        )
        report = validate_sigma_semantics(
            rule,
            [{"Image": "powershell.exe", "User": "analyst"}],
            [{"Image": "notepad.exe", "User": "analyst"}],
        )
        self.assertTrue(report["valid"], report)
        with self.assertRaisesRegex(SemanticValidationError, "outside its match set"):
            validate_sigma_semantics(
                rule.replace("1 of them", "3 of them"),
                [{"Image": "powershell.exe", "User": "analyst"}],
                [{"Image": "notepad.exe", "User": "analyst"}],
            )


    def test_sigma_cidr_numeric_and_exists_modifiers(self):
        rule = SIGMA.replace(
            "  selection:\n    Image|endswith: powershell.exe\n  condition: selection",
            "  selection:\n"
            "    SourceIp|cidr: 10.0.0.0/8\n"
            "    EventCount|gte: 5\n"
            "    CommandLine|exists: true\n"
            "  condition: selection",
        )
        report = validate_sigma_semantics(
            rule,
            [{"SourceIp": "10.20.30.40", "EventCount": 5, "CommandLine": "powershell"}],
            [{"SourceIp": "11.20.30.40", "EventCount": 5, "CommandLine": "powershell"}],
        )
        self.assertTrue(report["valid"], report)
        rule = SIGMA.replace(
            "  selection:\n    Image|endswith: powershell.exe\n  condition: selection",
            "  selection:\n    Image|exists: false\n  condition: selection",
        )
        report = validate_sigma_semantics(
            rule, [{"User": "analyst"}], [{"Image": "notepad.exe"}]
        )
        self.assertTrue(report["valid"], report)

    def test_sigma_rejects_invalid_cidr_and_non_boolean_exists(self):
        invalid_cidr = SIGMA.replace(
            "Image|endswith: powershell.exe", "SourceIp|cidr: not-a-network"
        )
        with self.assertRaisesRegex(SemanticValidationError, "Invalid Sigma CIDR"):
            validate_sigma_semantics(
                invalid_cidr, [{"SourceIp": "10.0.0.1"}], [{"SourceIp": "11.0.0.1"}]
            )
        invalid_exists = SIGMA.replace(
            "Image|endswith: powershell.exe", 'Image|exists: "yes"'
        )
        with self.assertRaisesRegex(SemanticValidationError, "exists modifier"):
            validate_sigma_semantics(
                invalid_exists, [{"Image": "powershell.exe"}], [{"Image": "notepad.exe"}]
            )

    def test_duplicate_yaml_mapping_keys_are_rejected(self):
        rule = SIGMA.replace(
            "    Image|endswith: powershell.exe",
            "    Image|endswith: powershell.exe\n    Image|endswith: cmd.exe",
        )
        with self.assertRaisesRegex(SemanticValidationError, "Duplicate YAML"):
            validate_sigma_semantics(
                rule, [{"Image": "powershell.exe"}], [{"Image": "notepad.exe"}]
            )

    def test_fixture_and_rule_bounds(self):
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA, [{"Image": "x"}] * 101, [{"Image": "y"}])
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA, [], [{"Image": "y"}])
        with self.assertRaises(SemanticValidationError):
            validate_sigma_semantics(SIGMA + (" " * (64 * 1024)), [{"Image": "x"}], [{"Image": "y"}])


class NativeSemanticTests(unittest.TestCase):
    def test_yara_positive_negative_when_scanner_available(self):
        if os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") != "1":
            self.skipTest("not running in an explicitly disposable worker")
        if not shutil.which("yara"):
            self.skipTest("YARA scanner is not installed")
        report = validate_yara_semantics(
            YARA, b"prefix ULTRON_SEMANTIC_FIXTURE suffix", b"ordinary benign fixture"
        )
        self.assertTrue(report["valid"], report)
        self.assertTrue(report["positive_hit"])
        self.assertFalse(report["negative_hit"])


    def test_yara_refuses_semantic_scan_outside_disposable_worker(self):
        with patch.dict(os.environ, {"ULTRON_NATIVE_VALIDATION_DISPOSABLE": "0"}):
            report = validate_yara_semantics(
                YARA, b"ULTRON_SEMANTIC_FIXTURE", b"ordinary benign fixture"
            )
        self.assertFalse(report["valid"])
        self.assertFalse(report["available"])
        self.assertFalse(report["deployment_performed"])
        self.assertFalse(report["malware_sample_executed"])

    def test_yara_missing_engine_is_unavailable_not_pass(self):
        with patch("altron.semantic_rule_validation.shutil.which", return_value=None):
            report = validate_yara_semantics(YARA, b"ULTRON_SEMANTIC_FIXTURE", b"benign")
        self.assertFalse(report["valid"])
        self.assertFalse(report["available"])


    def test_suricata_positive_and_negative_offline_pcap_when_available(self):
        if os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") != "1":
            self.skipTest("not running in an explicitly disposable worker")
        if not shutil.which("suricata") or not Path(os.environ.get("SURICATA_CONFIG", "/etc/suricata/suricata.yaml")).is_file():
            self.skipTest("Suricata binary/config is not installed")
        if wrpcap is None:
            self.skipTest("Scapy is not installed")
        rule = 'alert tcp any any -> any 443 (msg:"ULTRON synthetic fixture"; flow:to_server; content:"ULTRON_FIXTURE"; sid:900123; rev:1;)'
        with tempfile.TemporaryDirectory() as temp:
            positive_path = Path(temp) / "positive.pcap"
            negative_path = Path(temp) / "negative.pcap"
            positive = Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/TCP(sport=40000, dport=443)/Raw(load=b"ULTRON_FIXTURE")
            negative = Ether()/IP(src="192.0.2.11", dst="198.51.100.20")/TCP(sport=40001, dport=443)/Raw(load=b"ordinary benign bytes")
            wrpcap(str(positive_path), [positive])
            wrpcap(str(negative_path), [negative])
            report = validate_suricata_semantics(rule, positive_path.read_bytes(), negative_path.read_bytes())
        self.assertTrue(report["valid"], report)
        self.assertTrue(report["positive_hit"])
        self.assertFalse(report["negative_hit"])
        self.assertTrue(report["offline_pcap_replay_only"])
        self.assertFalse(report["live_interface_used"])


    def test_suricata_rejects_non_alert_and_side_effect_rules(self):
        with self.assertRaises(SemanticValidationError):
            validate_suricata_semantics(
                'drop tcp any any -> any 443 (msg:"fixture"; sid:900123; rev:1;)',
                b"pcap", b"pcap",
            )
        with self.assertRaises(SemanticValidationError):
            validate_suricata_semantics(
                'alert tcp any any -> any 443 (msg:"fixture"; filestore; sid:900123; rev:1;)',
                b"pcap", b"pcap",
            )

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
