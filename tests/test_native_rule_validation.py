import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from altron.native_rule_validation import NativeRuleValidator, NativeRuleValidationError

SIGMA = """title: Native validation fixture
id: 123e4567-e89b-12d3-a456-426614174000
status: test
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
  condition: selection
"""
YARA = """rule native_fixture {
  strings:
    $marker = "ULTRON_FIXTURE"
  condition:
    $marker
}
"""
SURICATA = 'alert tcp any any -> any 443 (msg:"ULTRON native fixture"; flow:to_server; sid:900123; rev:1;)'

class NativeRuleValidationUnitTests(unittest.TestCase):
    def setUp(self):
        self.validator = NativeRuleValidator(timeout_seconds=3)
        self._worker_gate = patch.dict(os.environ, {"ULTRON_NATIVE_VALIDATION_DISPOSABLE": "1"})
        self._worker_gate.start()

    def tearDown(self):
        self._worker_gate.stop()

    def test_native_validation_is_blocked_outside_disposable_worker(self):
        with patch.dict(os.environ, {"ULTRON_NATIVE_VALIDATION_DISPOSABLE": "0"}), patch(
            "altron.native_rule_validation.shutil.which", return_value="/usr/bin/sigma"
        ), patch("altron.native_rule_validation.subprocess.run") as run:
            report = self.validator.validate("sigma", SIGMA)
        self.assertFalse(report["available"])
        self.assertIn("disposable worker", report["error"])
        run.assert_not_called()

    def test_rejects_unsupported_format_and_unbounded_input(self):
        with self.assertRaises(NativeRuleValidationError):
            self.validator.validate("python", "print('no')")
        with self.assertRaises(NativeRuleValidationError):
            self.validator.validate("yara", "x" * (64 * 1024 + 1))
        with self.assertRaises(NativeRuleValidationError):
            self.validator.validate("yara", "rule x {\x00}")
        with self.assertRaises(NativeRuleValidationError):
            self.validator.validate("yara", 'include "external.yar"\nrule x { condition: true }')
        with self.assertRaises(NativeRuleValidationError):
            self.validator.validate("yara", 'import "pe"\nrule x { condition: true }')

    def test_reports_missing_native_engine_without_running_process(self):
        with patch("altron.native_rule_validation.shutil.which", return_value=None), patch(
            "altron.native_rule_validation.subprocess.run"
        ) as run:
            report = self.validator.validate("yara", YARA)
        self.assertFalse(report["valid"])
        self.assertFalse(report["available"])
        run.assert_not_called()

    def test_sigma_invocation_is_argument_list_and_temp_file_only(self):
        observed = {}
        def fake_run(argv, **kwargs):
            observed["argv"] = argv
            observed["kwargs"] = kwargs
            self.assertTrue(Path(argv[-1]).is_file())
            return Mock(returncode=0)
        with patch("altron.native_rule_validation.shutil.which", side_effect=lambda name: "/usr/bin/sigma" if name == "sigma" else None), patch(
            "altron.native_rule_validation.subprocess.run", side_effect=fake_run
        ):
            report = self.validator.validate("sigma", SIGMA)
        self.assertTrue(report["valid"])
        self.assertEqual(observed["argv"][1], "check")
        self.assertIs(observed["kwargs"]["shell"], False)
        self.assertIs(observed["kwargs"]["stdin"], __import__("subprocess").DEVNULL)
        self.assertFalse(Path(observed["argv"][-1]).exists())

    def test_yara_compiles_to_disposable_output_and_never_scans_target(self):
        def fake_run(argv, **kwargs):
            Path(argv[2]).write_bytes(b"compiled-rule")
            return Mock(returncode=0)
        with patch("altron.native_rule_validation.shutil.which", side_effect=lambda name: "/usr/bin/yarac" if name == "yarac" else None), patch(
            "altron.native_rule_validation.subprocess.run", side_effect=fake_run
        ) as run:
            report = self.validator.validate("yara", YARA)
        self.assertTrue(report["valid"])
        argv = run.call_args.args[0]
        self.assertEqual(len(argv), 3)
        self.assertTrue(argv[1].endswith(".yar"))
        self.assertTrue(argv[2].endswith(".yarc"))
        self.assertFalse(report["target_scanned"])

    def test_suricata_requires_trusted_config_and_uses_test_mode(self):
        with patch("altron.native_rule_validation.shutil.which", return_value="/usr/bin/suricata"):
            with self.assertRaises(NativeRuleValidationError):
                self.validator.validate("suricata", SURICATA)
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "suricata.yaml"
            config.write_text("vars: {}\n", encoding="utf-8")
            def fake_run(argv, **kwargs):
                self.assertIn("-T", argv)
                self.assertIn("-S", argv)
                self.assertIn("-c", argv)
                self.assertNotIn("-i", argv)
                self.assertNotIn("-r", argv)
                return Mock(returncode=0)
            with patch("altron.native_rule_validation.shutil.which", return_value="/usr/bin/suricata"), patch(
                "altron.native_rule_validation.subprocess.run", side_effect=fake_run
            ):
                report = self.validator.validate("suricata", SURICATA, suricata_config=str(config))
            self.assertTrue(report["valid"])
            self.assertFalse(report["target_scanned"])

    def test_timeout_is_reported_and_does_not_mark_deployment(self):
        import subprocess
        with patch("altron.native_rule_validation.shutil.which", return_value="/usr/bin/sigma"), patch(
            "altron.native_rule_validation.subprocess.run", side_effect=subprocess.TimeoutExpired("sigma", 3)
        ):
            report = self.validator.validate("sigma", SIGMA)
        self.assertFalse(report["valid"])
        self.assertIn("timed out", report["error"])
        self.assertFalse(report["deployment_performed"])

    def test_timeout_bounds(self):
        for value in (0, 61, True, "5"):
            with self.assertRaises(ValueError):
                NativeRuleValidator(value)


class NativeEngineSmokeTests(unittest.TestCase):
    """Real parser/compiler smoke tests; skipped locally when an engine is absent."""
    def test_sigma_native_check_when_installed(self):
        if os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") != "1":
            self.skipTest("not running in an explicitly disposable worker")
        if not (shutil.which("sigma") or shutil.which("sigma-cli")):
            self.skipTest("sigma-cli is not installed")
        report = NativeRuleValidator().validate("sigma", SIGMA)
        self.assertTrue(report["available"], report)
        self.assertTrue(report["valid"], report)

    def test_yara_native_compile_when_installed(self):
        if os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") != "1":
            self.skipTest("not running in an explicitly disposable worker")
        if not shutil.which("yarac"):
            self.skipTest("YARA compiler is not installed")
        report = NativeRuleValidator().validate("yara", YARA)
        self.assertTrue(report["available"], report)
        self.assertTrue(report["valid"], report)

    def test_suricata_native_test_when_installed(self):
        if os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") != "1":
            self.skipTest("not running in an explicitly disposable worker")
        binary = shutil.which("suricata")
        config = os.environ.get("SURICATA_CONFIG", "/etc/suricata/suricata.yaml")
        if not binary or not Path(config).is_file():
            self.skipTest("Suricata binary/config is not installed")
        report = NativeRuleValidator().validate("suricata", SURICATA, suricata_config=config)
        self.assertTrue(report["available"], report)
        self.assertTrue(report["valid"], report)


if __name__ == "__main__":
    unittest.main()
