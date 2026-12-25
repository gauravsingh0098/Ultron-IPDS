import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from altron.detection_engineering import DetectionEngineeringRegistry
from altron.rule_deployment import RuleDeploymentService

SIGMA = """title: Deployment test
id: 123e4567-e89b-12d3-a456-426614174000
status: test
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
  condition: selection
"""

SURICATA = 'alert tcp any any -> any 443 (msg:"Fixture TLS marker"; flow:to_server; sid:900001; rev:1;)'


class RuleDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.registry = DetectionEngineeringRegistry(str(self.base / "registry.sqlite3"))
        self.settings = {
            "rule_deployment_enabled": True,
            "rule_deployment_root": str(self.base / "managed-rules"),
            "suricata_rule_reload_enabled": False,
        }
        self.service = RuleDeploymentService(self.registry, lambda: self.settings)

    def tearDown(self):
        self.temp.cleanup()

    def _approved_candidate(self, fmt="sigma", content=SIGMA):
        item = self.registry.create_candidate("Deployment candidate", fmt, content)
        native = {
            "valid": True, "available": True, "engine": fmt, "validator": "native",
            "native_engine_executed": True, "deployment_performed": False,
            "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate", return_value=native):
            checked = self.registry.validate_candidate_native(item["rule_id"], "tester")
        self.assertEqual(checked["status"], "validated")
        if fmt == "sigma":
            self.registry.validate_candidate_semantics(
                item["rule_id"],
                {
                    "positive_events": [{"Image": r"C:\\Windows\\powershell.exe"}],
                    "negative_events": [{"Image": r"C:\\Windows\\notepad.exe"}],
                },
                actor="tester",
            )
        elif fmt == "suricata":
            with patch(
                "altron.semantic_rule_validation.validate_suricata_semantics",
                return_value={
                    "valid": True, "available": True, "engine": "suricata",
                    "positive_hit": True, "negative_hit": False,
                },
            ):
                self.registry.validate_candidate_semantics(
                    item["rule_id"],
                    {"positive_pcap": b"synthetic-positive", "negative_pcap": b"synthetic-negative"},
                    actor="tester",
                )
        return self.registry.review_candidate(
            item["rule_id"], "approve_deploy", "reviewer", "native and semantic validation passed"
        )

    def test_deployment_is_disabled_by_default(self):
        self.settings["rule_deployment_enabled"] = False
        with self.assertRaisesRegex(RuntimeError, "disabled"):
            self.service.deploy_candidate("missing")

    def test_requires_explicit_deployment_approval_and_native_validation(self):
        item = self.registry.create_candidate("Draft", "sigma", SIGMA)
        with self.assertRaises(ValueError):
            self.service.deploy_candidate(item["rule_id"])
        with self.assertRaises(ValueError):
            self.registry.review_candidate(item["rule_id"], "approve_deploy", "reviewer", "not validated")

    def test_publishes_native_validated_candidate_and_rolls_back_previous_file(self):
        approved = self._approved_candidate()
        target_dir = Path(self.settings["rule_deployment_root"]) / "sigma"
        target_dir.mkdir(parents=True)
        target = target_dir / (approved["rule_id"] + ".yml")
        target.write_text("previous managed rule\n", encoding="utf-8")

        result = self.service.deploy_candidate(approved["rule_id"], "deployer")
        self.assertEqual(result["status"], "deployed")
        self.assertTrue(result["deployment_performed"])
        self.assertEqual(target.read_text(encoding="utf-8"), SIGMA.strip())
        rollback = self.service.rollback_latest(approved["rule_id"], "operator")
        self.assertEqual(rollback["status"], "rolled_back")
        self.assertEqual(target.read_text(encoding="utf-8"), "previous managed rule\n")

    def test_suricata_reload_uses_fixed_argument_array_and_can_be_enabled(self):
        approved = self._approved_candidate("suricata", SURICATA)
        binary = self.base / "suricatasc"
        socket_path = self.base / "suricata.sock"
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        binary.chmod(0o755)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control_socket:
            control_socket.bind(str(socket_path))
        self.settings.update({
            "suricata_rule_reload_enabled": True,
            "suricatasc_path": str(binary),
            "suricata_socket": str(socket_path),
        })
        runner = Mock(return_value=SimpleNamespace(returncode=0, stdout="ok", stderr=""))
        service = RuleDeploymentService(self.registry, lambda: self.settings, runner=runner)
        result = service.deploy_candidate(approved["rule_id"], "deployer")
        self.assertTrue(result["runtime_reload"]["reloaded"])
        self.assertEqual(runner.call_args.args[0], [
            str(binary), "-s", str(socket_path), "-c", "reload-rules"
        ])
        self.assertFalse(runner.call_args.kwargs.get("shell", False))

    def test_failed_suricata_reload_restores_previous_rule_file(self):
        approved = self._approved_candidate("suricata", SURICATA)
        target_dir = Path(self.settings["rule_deployment_root"]) / "suricata"
        target_dir.mkdir(parents=True)
        target = target_dir / (approved["rule_id"] + ".rules")
        target.write_text("previous rule\n", encoding="utf-8")
        binary = self.base / "suricatasc"
        socket_path = self.base / "suricata.sock"
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        binary.chmod(0o755)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control_socket:
            control_socket.bind(str(socket_path))
        self.settings.update({
            "suricata_rule_reload_enabled": True,
            "suricatasc_path": str(binary),
            "suricata_socket": str(socket_path),
        })
        runner = Mock(return_value=SimpleNamespace(returncode=1, stdout="", stderr="reload error"))
        service = RuleDeploymentService(self.registry, lambda: self.settings, runner=runner)
        with self.assertRaisesRegex(RuntimeError, "reload failed"):
            service.deploy_candidate(approved["rule_id"], "deployer")
        self.assertEqual(target.read_text(encoding="utf-8"), "previous rule\n")

    def test_rollback_remains_available_after_new_deployments_are_disabled(self):
        approved = self._approved_candidate()
        self.service.deploy_candidate(approved["rule_id"], "deployer")
        self.settings["rule_deployment_enabled"] = False
        result = self.service.rollback_latest(approved["rule_id"], "operator")
        self.assertEqual(result["status"], "rolled_back")

    def test_refuses_rollback_when_target_was_changed_outside_ultron(self):
        approved = self._approved_candidate()
        self.service.deploy_candidate(approved["rule_id"], "deployer")
        target = (Path(self.settings["rule_deployment_root"]) / "sigma"
                  / (approved["rule_id"] + ".yml"))
        target.write_text("external administrator change\\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "changed outside ULTRON"):
            self.service.rollback_latest(approved["rule_id"], "operator")
        self.assertEqual(target.read_text(encoding="utf-8"), "external administrator change\\n")

    def test_refuses_symbolic_link_as_deployment_root(self):
        approved = self._approved_candidate()
        real_root = self.base / "real-managed-rules"
        real_root.mkdir()
        link_root = self.base / "linked-managed-rules"
        link_root.symlink_to(real_root, target_is_directory=True)
        self.settings["rule_deployment_root"] = str(link_root)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            self.service.deploy_candidate(approved["rule_id"], "deployer")

    def _ai_validated_candidate(self):
        item = self.registry.create_candidate("AI deployment candidate", "sigma", SIGMA)
        native = {
            "valid": True, "available": True, "engine": "sigma", "validator": "native",
            "native_engine_executed": True, "deployment_performed": False,
            "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate", return_value=native):
            checked = self.registry.validate_candidate_native(item["rule_id"], "tester")
        self.registry.validate_candidate_semantics(
            item["rule_id"],
            {
                "positive_events": [{"Image": r"C:\\Windows\\powershell.exe"}],
                "negative_events": [{"Image": r"C:\\Windows\\notepad.exe"}],
            },
            actor="tester",
        )
        self.registry.record_ai_draft_metadata(item["rule_id"], "ai-test", {
            "provider": "local_ollama", "model": "test-model",
            "rationale": "Test-only AI provenance.", "mitre_techniques": [],
        })
        return checked

    def test_opt_in_auto_deploy_publishes_only_ai_candidate_after_native_validation(self):
        candidate = self._ai_validated_candidate()
        self.settings["rule_auto_deploy_enabled"] = True
        result = self.service.auto_deploy_candidate(candidate["rule_id"])
        self.assertEqual(result["status"], "deployed")
        target = (Path(self.settings["rule_deployment_root"]) / "sigma"
                  / (candidate["rule_id"] + ".yml"))
        self.assertEqual(target.read_text(encoding="utf-8"), SIGMA.strip())

    def test_auto_deploy_requires_explicit_policy_and_ai_provenance(self):
        candidate = self._ai_validated_candidate()
        with self.assertRaisesRegex(RuntimeError, "disabled"):
            self.service.auto_deploy_candidate(candidate["rule_id"])
        self.settings["rule_auto_deploy_enabled"] = True
        manual = self.registry.create_candidate("Manual candidate", "sigma", SIGMA)
        native = {
            "valid": True, "available": True, "engine": "sigma", "validator": "native",
            "native_engine_executed": True, "deployment_performed": False,
            "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate", return_value=native):
            self.registry.validate_candidate_native(manual["rule_id"], "tester")
        with self.assertRaisesRegex(ValueError, "AI-generated"):
            self.service.auto_deploy_candidate(manual["rule_id"])

    def test_auto_deploy_does_not_apply_ai_provenance_to_a_revised_version(self):
        candidate = self._ai_validated_candidate()
        self.registry.revise_candidate(candidate["rule_id"], SIGMA.replace("Deployment test", "Revised"), "operator")
        native = {
            "valid": True, "available": True, "engine": "sigma", "validator": "native",
            "native_engine_executed": True, "deployment_performed": False,
            "target_scanned": False,
        }
        with patch("altron.native_rule_validation.NativeRuleValidator.validate", return_value=native):
            self.registry.validate_candidate_native(candidate["rule_id"], "tester")
        self.settings["rule_auto_deploy_enabled"] = True
        with self.assertRaisesRegex(ValueError, "AI-generated"):
            self.service.auto_deploy_candidate(candidate["rule_id"])

    def test_status_reports_approval_and_validation_gates(self):
        status = self.service.status()
        self.assertTrue(status["approval_required"])
        self.assertTrue(status["native_validation_required"])
        self.assertTrue(status["deployment_enabled"])
        self.assertFalse(status["suricata_runtime_reload_enabled"])
        self.assertFalse(status["auto_deploy_enabled"])


if __name__ == "__main__":
    unittest.main()
