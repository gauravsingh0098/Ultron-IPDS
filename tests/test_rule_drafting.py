import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from altron.detection_engineering import DetectionEngineeringRegistry
from altron.rule_drafting import DetectionRuleDrafter

SIGMA = """title: Suspicious PowerShell
id: 123e4567-e89b-12d3-a456-426614174000
status: test
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\\\powershell.exe'
  condition: selection
"""


class DetectionRuleDrafterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry = DetectionEngineeringRegistry(str(Path(self.temp.name) / "rules.sqlite3"))
        self.settings = {
            "ai_enabled": True,
            "ai_provider": "ollama", "ollama_base_url": "http://127.0.0.1:11434",
            "ollama_model": "test-model", "ollama_timeout_seconds": 5,
        }
        self.proposal = {
            "name": "Suspicious PowerShell", "content": SIGMA,
            "rationale": "Detects process creation with a PowerShell image path.",
            "mitre_techniques": ["T1059.001", "not-an-id", "T1059.001"],
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_ai_draft_is_persisted_structurally_checked_and_audited(self):
        client = Mock()
        client.chat_json.return_value = self.proposal
        with patch("core.sentinel_agents.OllamaClient", return_value=client):
            result = DetectionRuleDrafter(lambda: self.settings).create_candidate(
                self.registry, "Detect suspicious PowerShell", "sigma",
                evidence_context="process creation telemetry", actor="analyst",
            )
        self.assertEqual(result["status"], "structurally_validated")
        self.assertTrue(result["validation"]["valid"])
        self.assertEqual(result["draft_metadata"]["mitre_techniques"], ["T1059.001"])
        self.assertEqual(result["draft_metadata"]["mitre_mapping_status"], "ai_suggested_unverified")
        self.assertFalse(result["draft_metadata"]["deployment_performed"])
        self.assertIn("ai_draft_generated", [x["action"] for x in self.registry.audit_history(result["rule_id"])])

    def test_ai_drafting_is_disabled_when_setting_is_not_explicitly_enabled(self):
        settings = {**self.settings, "ai_enabled": False}
        with self.assertRaisesRegex(RuntimeError, "disabled"):
            DetectionRuleDrafter(lambda: settings).generate("detect suspicious behavior", "sigma")

    def test_invalid_format_and_empty_request_are_rejected(self):
        drafter = DetectionRuleDrafter(lambda: self.settings)
        with self.assertRaises(ValueError):
            drafter.generate("test", "python")
        with self.assertRaises(ValueError):
            drafter.generate(" ", "sigma")

    def test_model_output_requires_name_content_and_rationale(self):
        client = Mock()
        client.chat_json.return_value = {"name": "bad", "content": SIGMA}
        with patch("core.sentinel_agents.OllamaClient", return_value=client):
            with self.assertRaises(ValueError):
                DetectionRuleDrafter(lambda: self.settings).generate("test", "sigma")

    def test_invalid_generated_sigma_remains_a_draft(self):
        client = Mock()
        client.chat_json.return_value = {**self.proposal, "content": "title: incomplete"}
        with patch("core.sentinel_agents.OllamaClient", return_value=client):
            result = DetectionRuleDrafter(lambda: self.settings).create_candidate(
                self.registry, "detect something", "sigma"
            )
        self.assertEqual(result["status"], "draft")
        self.assertFalse(result["validation"]["valid"])

    def test_auto_provider_falls_back_to_local_ollama_when_nvidia_unavailable(self):
        client = Mock()
        client.chat_json.return_value = self.proposal
        settings = {**self.settings, "ai_provider": "auto"}
        with patch("altron.llm.NvidiaNimClient", side_effect=RuntimeError("no key")):
            with patch("core.sentinel_agents.OllamaClient", return_value=client):
                self.assertEqual(DetectionRuleDrafter(lambda: settings).generate("detect", "sigma")["provider"], "local_ollama")

    def test_auto_provider_falls_back_when_nvidia_request_fails(self):
        nvidia, ollama = Mock(), Mock()
        nvidia.chat_json.side_effect = RuntimeError("remote unavailable")
        ollama.chat_json.return_value = self.proposal
        settings = {**self.settings, "ai_provider": "auto"}
        with patch("altron.llm.NvidiaNimClient", return_value=nvidia):
            with patch("core.sentinel_agents.OllamaClient", return_value=ollama):
                self.assertEqual(DetectionRuleDrafter(lambda: settings).generate("detect", "sigma")["provider"], "local_ollama")

    def test_explicit_nvidia_failure_does_not_switch_provider(self):
        settings = {**self.settings, "ai_provider": "nvidia"}
        with patch("altron.llm.NvidiaNimClient", side_effect=RuntimeError("no key")):
            with self.assertRaises(RuntimeError):
                DetectionRuleDrafter(lambda: settings).generate("detect", "sigma")

    def test_sensitive_context_is_redacted_before_provider(self):
        client = Mock()
        client.chat_json.return_value = self.proposal
        with patch("core.sentinel_agents.OllamaClient", return_value=client):
            DetectionRuleDrafter(lambda: self.settings).generate(
                "detect auth anomalies", "sigma", "Authorization: Bearer supersecretvalue"
            )
        self.assertNotIn("supersecretvalue", client.chat_json.call_args.args[1])
        self.assertIn("[REDACTED]", client.chat_json.call_args.args[1])

    def test_output_bounds_are_enforced(self):
        with self.assertRaises(ValueError):
            DetectionRuleDrafter._normalise_response({**self.proposal, "content": "x" * 65537}, "sigma")
        with self.assertRaises(ValueError):
            DetectionRuleDrafter._normalise_response({**self.proposal, "rationale": "x" * 1001}, "sigma")


if __name__ == "__main__":
    unittest.main()
