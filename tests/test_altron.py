import json, os, socket, tempfile, unittest
from unittest.mock import patch
from pathlib import Path
import sys

# Keep direct unittest discovery (python -m unittest discover -s tests)
# working from a clean checkout without requiring an editable package install.
PROJECT_SRC = str(Path(__file__).resolve().parents[1] / "src")
if PROJECT_SRC not in sys.path:
    sys.path.insert(0, PROJECT_SRC)
from altron.brain import AltronBrain, AltronPolicy
from altron.forensics import EvidenceVault
from altron.honeypot import HoneyPortManager
from altron.redteam import RedTeamScope, PassiveWebAssessment
from altron.threat_intel import ThreatIntelStore
from altron.protection import ProtectionPlanner
from altron.assistant import AltronTaskAssistant
from altron.llm import NvidiaNimClient, _redact_sensitive_context
from core.sentinel_settings import SentinelSettings

class AltronTests(unittest.TestCase):
    def test_policy_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            p = AltronPolicy(str(Path(d) / "policy.json"))
            value = p.update({"enabled": True, "automation_level": "autonomous",
                              "auto_actions": ["TEMP_BLOCK", "EMERGENCY_LOCKDOWN", "SHELL"]})
            self.assertEqual(value["auto_actions"], ["TEMP_BLOCK"])

    def test_protected_asset_never_auto_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            p = AltronPolicy(str(Path(d) / "policy.json"))
            p.update({"enabled": True, "automation_level": "autonomous"})
            brain = AltronBrain(p, str(Path(d) / "audit.jsonl"), str(Path(d) / "incidents.sqlite3"))
            incident = brain.ingest_incident({"source_ip": "127.0.0.1", "severity": "CRITICAL", "threat_score": 99})
            plan = brain.investigate(incident["id"])["response_plan"]
            self.assertEqual(plan["action"], "HUMAN_REVIEW")
            self.assertTrue(plan["requires_approval"])
            brain.store.close()

    def test_evidence_manifest_hash(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "evidence"; root.mkdir()
            (root / "sample.txt").write_text("evidence", encoding="utf-8")
            item = EvidenceVault(str(root)).manifest(["sample.txt"])["entries"][0]
            self.assertEqual(item["status"], "hashed")
            self.assertEqual(len(item["sha256"]), 64)

    def test_evidence_manifest_enforces_file_and_total_byte_limits(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "evidence"
            root.mkdir()
            (root / "first.txt").write_bytes(b"1234")
            (root / "second.txt").write_bytes(b"5678")
            (root / "large.txt").write_bytes(b"123456")
            vault = EvidenceVault(str(root))
            with patch("altron.forensics.MAX_MANIFEST_FILE_BYTES", 5), patch(
                "altron.forensics.MAX_MANIFEST_TOTAL_BYTES", 6
            ):
                result = vault.manifest(["first.txt", "second.txt", "large.txt"])
        self.assertEqual(result["entries"][0]["status"], "hashed")
        self.assertEqual(result["entries"][1]["status"], "rejected")
        self.assertIn("total hashing budget", result["entries"][1]["reason"])
        self.assertEqual(result["entries"][2]["status"], "rejected")
        self.assertIn("size limit", result["entries"][2]["reason"])
        self.assertEqual(result["limits"]["max_files"], 100)

    def test_evidence_iterators_consume_only_their_bounded_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "evidence"
            root.mkdir()
            vault = EvidenceVault(str(root))

            class BoundedPaths(list):
                def __init__(self, limit, suffix, consumed):
                    super().__init__()
                    self.limit, self.suffix, self.consumed = limit, suffix, consumed

                def __iter__(self):
                    for index in range(1000):
                        self.consumed.append(index)
                        if index >= self.limit:
                            raise AssertionError("evidence path iterator exceeded its bound")
                        yield f"missing-{index}.{self.suffix}"

            manifest_consumed, timeline_consumed = [], []
            manifest = vault.manifest(BoundedPaths(100, "bin", manifest_consumed))
            timeline = vault.timeline_jsonl(BoundedPaths(50, "jsonl", timeline_consumed))

        self.assertEqual(len(manifest["entries"]), 100)
        self.assertEqual(len(manifest_consumed), 100)
        self.assertEqual(len(timeline["rejected"]), 50)
        self.assertEqual(len(timeline_consumed), 50)

    def test_honeypot_loopback_only(self):
        with self.assertRaises(ValueError): HoneyPortManager("0.0.0.0")

    def test_honeypot_ipv6_loopback_uses_ipv6_socket(self):
        with patch("altron.honeypot.socket.socket") as socket_factory:
            server = socket_factory.return_value
            server.accept.side_effect = OSError("closed")
            manager = HoneyPortManager("::1")
            result = manager.start([2223])
            manager.stop()
        self.assertEqual(result["started"], [2223])
        self.assertEqual(socket_factory.call_args.args[0], socket.AF_INET6)

    def test_redteam_requires_explicit_https_scope(self):
        scope = RedTeamScope(["example.org"])
        audit = PassiveWebAssessment(scope)
        with self.assertRaises(PermissionError):
            audit.inspect_https("https://not-in-scope.example/")

    def test_threat_intel_unknown_is_not_assumed_malicious(self):
        with tempfile.TemporaryDirectory() as d:
            store = ThreatIntelStore(str(Path(d) / "intel.sqlite3"))
            self.assertEqual(store.lookup("192.0.2.10")["reputation"], "unknown")
            self.assertEqual(store.add_ip("192.0.2.10", "unit-test", 90)["reputation"], "listed")

    def test_protection_actions_are_approval_gated(self):
        proposal = ProtectionPlanner().propose("database", "Suspicious database activity")
        self.assertEqual(proposal.action, "DATABASE_READ_ONLY")
        self.assertTrue(proposal.approval_required)

    def test_nvidia_prompt_redacts_credentials(self):
        cleaned = _redact_sensitive_context("Authorization: Bearer abc123 password=secret token=xyz")
        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("secret", cleaned)
        self.assertNotIn("xyz", cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_nvidia_client_sends_bounded_json_request_without_context_secrets(self):
        response_payload = {
            "choices": [{
                "message": {
                    "content": json.dumps({"intent": "capabilities", "argument": ""})
                }
            }]
        }

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, traceback):
                return False

            def read(self, limit):
                self.limit = limit
                return json.dumps(response_payload).encode("utf-8")

        with patch.dict(os.environ, {"NVIDIA_API_KEY": "test-api-key-123"}):
            client = NvidiaNimClient("test/model", timeout=30)
            with patch("altron.llm.urllib.request.urlopen", return_value=FakeResponse()) as opener:
                result = client.chat_json(
                    "system prompt",
                    'Authorization: Bearer bearer-secret-value '
                    '{"api_key": "json-api-secret", "password": "json-password-secret"}',
                )

        self.assertEqual(result["intent"], "capabilities")
        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, NvidiaNimClient.BASE_URL)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.headers.get("Authorization"), "Bearer test-api-key-123")
        self.assertEqual(opener.call_args.kwargs["timeout"], 30)
        sent = json.loads(request.data.decode("utf-8"))
        context = sent["messages"][1]["content"]
        self.assertNotIn("bearer-secret-value", context)
        self.assertNotIn("json-api-secret", context)
        self.assertNotIn("json-password-secret", context)
        self.assertIn("[REDACTED]", context)

    def test_nvidia_redaction_handles_json_and_header_credentials(self):
        cleaned = _redact_sensitive_context(
            '{"Authorization": "Bearer abcdefghijkl", '
            '"access_token": "access-secret", "client_secret": "client-secret", '
            '"Cookie": "session=private-value"}'
        )
        for secret in ("abcdefghijkl", "access-secret", "client-secret", "private-value"):
            self.assertNotIn(secret, cleaned)
        self.assertGreaterEqual(cleaned.count("[REDACTED]"), 4)

    def test_nvidia_client_requires_environment_key(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "NVIDIA_API_KEY"):
                NvidiaNimClient("nvidia/nemotron-3-nano-30b-a3b")

    def test_nvidia_settings_are_validated(self):
        with tempfile.TemporaryDirectory() as d:
            settings = SentinelSettings(str(Path(d) / "settings.json"))
            saved = settings.update({"ai_provider": "nvidia", "nvidia_model": "custom/model",
                                     "nvidia_timeout_seconds": 999})
            self.assertEqual(saved["ai_provider"], "nvidia")
            self.assertEqual(saved["nvidia_model"], "custom/model")
            self.assertEqual(saved["nvidia_timeout_seconds"], 180)
            self.assertNotIn("nvidia_api_key", saved)

    def test_task_assistant_uses_safe_fallback_without_local_model(self):
        with tempfile.TemporaryDirectory() as d:
            policy = AltronPolicy(str(Path(d) / "policy.json"))
            brain = AltronBrain(policy, str(Path(d) / "audit.jsonl"), str(Path(d) / "incidents.sqlite3"))
            evidence = EvidenceVault(str(Path(d) / "evidence"))
            intel = ThreatIntelStore(str(Path(d) / "intel.sqlite3"))
            scope = RedTeamScope([])
            assistant = AltronTaskAssistant(
                lambda: {"ollama_base_url": "https://invalid", "ollama_model": "test"},
                brain, evidence, intel, scope, ProtectionPlanner())
            caps = assistant.handle("show capabilities")
            self.assertEqual(caps["intent"], "capabilities")
            lookup = assistant.handle("lookup IOC 192.0.2.10")
            self.assertEqual(lookup["result"]["reputation"], "unknown")
            brain.store.close()


    def test_protected_network_policy_covers_private_and_ipv6_ranges(self):
        with tempfile.TemporaryDirectory() as d:
            policy = AltronPolicy(str(Path(d) / "policy.json"))
            for address in (
                "127.0.0.1", "10.1.2.3", "172.31.9.4", "192.168.1.20",
                "::1", "fd00::10", "fe80::1", "::ffff:192.168.1.10",
                "100.64.0.1", "192.0.2.1", "198.18.0.1",
                "224.0.0.1", "255.255.255.255", "2001:db8::1",
            ):
                self.assertTrue(policy.is_protected_ip(address), address)
            self.assertFalse(policy.is_protected_ip("8.8.8.8"))
            self.assertTrue(policy.is_protected_ip("not-an-ip"))
            policy.update({"protected_ips": ["203.0.113.0/24"]})
            self.assertTrue(policy.is_protected_ip("203.0.113.12"))

    def test_protected_network_incident_requires_human_review(self):
        with tempfile.TemporaryDirectory() as d:
            policy = AltronPolicy(str(Path(d) / "policy.json"))
            policy.update({"enabled": True, "automation_level": "autonomous"})
            brain = AltronBrain(
                policy, str(Path(d) / "audit.jsonl"),
                str(Path(d) / "incidents.sqlite3"),
            )
            incident = brain.ingest_incident({
                "source_ip": "192.168.1.25",
                "severity": "CRITICAL",
                "threat_score": 99,
            })
            plan = brain.plan_response(incident)
            self.assertEqual(plan["action"], "HUMAN_REVIEW")
            self.assertTrue(plan["requires_approval"])
            brain.store.close()

    def test_incidents_investigations_and_actions_persist_across_brain_restart(self):
        with tempfile.TemporaryDirectory() as d:
            policy_path = str(Path(d) / "policy.json")
            audit_path = str(Path(d) / "audit.jsonl")
            db_path = str(Path(d) / "incidents.sqlite3")
            policy = AltronPolicy(policy_path)
            first = AltronBrain(policy, audit_path, db_path)
            incident = first.ingest_incident({
                "source_ip": "203.0.113.8",
                "severity": "HIGH",
                "category": "test",
                "signature": "persistence test",
                "threat_score": 88,
            })
            first.investigate(incident["id"])
            first.record_action(
                incident["id"], "TEMP_BLOCK", "registered",
                actor="unit-test", details={"duration_seconds": 300},
            )
            first.store.close()

            second = AltronBrain(AltronPolicy(policy_path), audit_path, db_path)
            restored = second.store.get_incident(incident["id"])
            self.assertEqual(restored["signature"], "persistence test")
            self.assertEqual(restored["status"], "investigating")
            self.assertEqual(len(second.store.list_investigations(incident["id"])), 1)
            actions = second.store.list_actions(incident["id"])
            self.assertEqual(len(actions), 1)
            self.assertEqual(actions[0]["action"], "TEMP_BLOCK")
            self.assertEqual(second.status()["incidents_seen"], 1)
            self.assertEqual(second.status()["open_incidents"], 0)
            self.assertEqual(second.status()["active_incidents"], 1)
            second.store.close()

    def test_incident_lifecycle_rejects_unknown_status(self):
        with tempfile.TemporaryDirectory() as d:
            brain = AltronBrain(
                AltronPolicy(str(Path(d) / "policy.json")),
                str(Path(d) / "audit.jsonl"),
                str(Path(d) / "incidents.sqlite3"),
            )
            incident = brain.ingest_incident({"source_ip": "203.0.113.9"})
            with self.assertRaises(ValueError):
                brain.store.update_incident(incident["id"], status="delete_everything")
            updated = brain.store.update_incident(
                incident["id"], status="resolved", decision="Analyst confirmed benign"
            )
            self.assertEqual(updated["status"], "resolved")
            self.assertEqual(updated["decision"], "Analyst confirmed benign")
            brain.store.close()


if __name__ == "__main__": unittest.main()
