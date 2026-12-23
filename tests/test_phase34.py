import json
import tempfile
import unittest
from pathlib import Path

from altron.brain import AltronBrain, AltronPolicy
from altron.correlation import CorrelationEngine
from altron.forensics import EvidenceVault
from altron.threat_intel import ThreatIntelStore, normalize_indicator


class CorrelationTests(unittest.TestCase):
    def test_correlates_reconnaissance_then_web_exploitation(self):
        clock_value = [100.0]
        engine = CorrelationEngine(clock=lambda: clock_value[0])
        first = engine.correlate({
            "id": "event-1", "source_ip": "203.0.113.10",
            "category": "Port Scan", "signature": "TCP port scan",
        })
        self.assertIsNone(first)
        clock_value[0] += 12
        result = engine.correlate({
            "id": "event-2", "source_ip": "203.0.113.10",
            "category": "SQLi", "signature": "SQL injection attempt",
        })
        self.assertIsNotNone(result)
        self.assertEqual(result["rule"], "recon_then_exploit")
        self.assertEqual(result["score_bonus"], 18)
        self.assertEqual(result["authority"], "advisory_only")
        self.assertEqual(result["evidence_ids"], ["event-1", "event-2"])

    def test_does_not_correlate_different_sources_or_unknown_addresses(self):
        engine = CorrelationEngine()
        engine.correlate({"id": "a", "source_ip": "203.0.113.1", "category": "Port Scan"})
        result = engine.correlate({"id": "b", "source_ip": "203.0.113.2", "category": "SQLi"})
        self.assertIsNone(result)
        self.assertIsNone(engine.correlate({"source_ip": "unknown", "category": "SQLi"}))

    def test_old_events_expire_from_window(self):
        clock_value = [0.0]
        engine = CorrelationEngine(clock=lambda: clock_value[0], window_seconds=60)
        engine.correlate({"id": "old", "source_ip": "203.0.113.9", "category": "Port Scan"})
        clock_value[0] += 61
        result = engine.correlate({"id": "new", "source_ip": "203.0.113.9", "category": "SQLi"})
        self.assertIsNone(result)

    def test_brain_persists_correlation_as_advisory_incident_context(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = AltronPolicy(str(root / "policy.json"))
            policy.update({"enabled": True, "automation_level": "autonomous"})
            brain = AltronBrain(
                policy, str(root / "audit.jsonl"), str(root / "incidents.sqlite3")
            )
            try:
                brain.ingest_incident({
                    "id": "scan-1", "source_ip": "203.0.113.22",
                    "severity": "MEDIUM", "category": "Port Scan",
                    "signature": "TCP port scan", "threat_score": 35,
                })
                second = brain.ingest_incident({
                    "id": "exploit-1", "source_ip": "203.0.113.22",
                    "severity": "MEDIUM", "category": "SQLi",
                    "signature": "SQL injection", "threat_score": 55,
                })
                self.assertEqual(second["correlation"]["rule"], "recon_then_exploit")
                self.assertEqual(second["threat_score"], 73)
                response = brain.plan_response(second)
                self.assertEqual(response["action"], "TEMP_BLOCK")
                self.assertTrue(response["requires_approval"])
                self.assertEqual(response["execution"], "recommendation_only")
                investigation = brain.investigate(second["id"])
                self.assertEqual(investigation["correlation"]["correlation_id"],
                                 second["correlation"]["correlation_id"])
                self.assertIn("Correlation:", " ".join(investigation["observed_facts"]))
            finally:
                brain.store.close()


class ThreatIntelTests(unittest.TestCase):
    def test_normalizes_ip_domain_and_hash_indicators(self):
        self.assertEqual(normalize_indicator("2001:db8::1"), ("2001:db8::1", "ip"))
        self.assertEqual(normalize_indicator("Example.COM"), ("example.com", "domain"))
        digest = "a" * 64
        self.assertEqual(normalize_indicator(digest), (digest, "sha256"))
        with self.assertRaises(ValueError):
            normalize_indicator("not a domain")
        with self.assertRaises(ValueError):
            normalize_indicator("999.999.999.999")
        with self.assertRaises(ValueError):
            normalize_indicator("a" * 64, kind="sha1")

    def test_typed_ioc_lookup_and_bounded_feed_import(self):
        with tempfile.TemporaryDirectory() as directory:
            store = ThreatIntelStore(str(Path(directory) / "intel.sqlite3"))
            listed = store.add_indicator("Example.COM", "unit-feed", 88, 3600)
            self.assertEqual(listed["indicator"], "example.com")
            self.assertEqual(listed["reputation"], "listed")
            feed = store.import_feed([
                {"value": "203.0.113.40", "kind": "ip"},
                {"value": "bad indicator", "kind": "domain"},
                "b" * 64,
            ], "bulk-test", confidence=70, ttl_seconds=3600)
            self.assertEqual(feed["accepted"], 2)
            self.assertEqual(feed["rejected"], 1)
            self.assertEqual(store.lookup("203.0.113.40")["reputation"], "listed")
            self.assertEqual(store.lookup("b" * 64)["kind"], "sha256")
            self.assertEqual(store.lookup("unknown.example")["reputation"], "unknown")
            with self.assertRaises(ValueError):
                store.add_ip("203.0.113.99", "", 50, 3600)

    def test_expired_ioc_is_not_returned_as_listed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "intel.sqlite3")
            store = ThreatIntelStore(path)
            store.add_ip("203.0.113.50", "test", 90, 3600)
            import sqlite3
            with sqlite3.connect(path) as db:
                db.execute("UPDATE indicators SET expires_at = 0 WHERE indicator = ?",
                           ("203.0.113.50",))
            self.assertEqual(store.lookup("203.0.113.50")["reputation"], "unknown")


class ForensicsTests(unittest.TestCase):
    def test_manifest_records_metadata_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            sample = root / "capture.txt"
            sample.write_text("original evidence", encoding="utf-8")
            vault = EvidenceVault(str(root))
            manifest = vault.manifest(["capture.txt"], case_id="CASE-01", collector="analyst")
            self.assertEqual(manifest["entries"][0]["status"], "hashed")
            self.assertEqual(manifest["case_id"], "CASE-01")
            self.assertIn("modified_at", manifest["entries"][0])
            self.assertTrue(vault.verify_manifest(manifest["manifest_path"])["verified"])
            sample.write_text("changed evidence", encoding="utf-8")
            self.assertFalse(vault.verify_manifest(manifest["manifest_path"])["verified"])

    def test_jsonl_timeline_is_sorted_and_does_not_expose_raw_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            source = root / "events.jsonl"
            source.write_text(
                json.dumps({"timestamp": "2026-01-02T00:00:00Z", "event": "alert",
                            "src": "203.0.113.2", "msg": "SQLi detected token=topsecretvalue",
                            "password": "never expose"}) + "\n" +
                json.dumps({"timestamp": 1767225540, "event_type": "login",
                            "message": "failed login"}) + "\n",
                encoding="utf-8",
            )
            result = EvidenceVault(str(root)).timeline_jsonl(["events.jsonl"])
            self.assertEqual(result["event_count"], 2)
            self.assertEqual(result["ordering"], "ascending_utc")
            self.assertNotIn("password", json.dumps(result))
            self.assertNotIn("topsecretvalue", json.dumps(result))
            self.assertEqual(result["events"][0]["event_type"], "login")

    def test_timeline_rejects_paths_outside_evidence_root(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "evidence"
            root.mkdir()
            outside = base / "outside.jsonl"
            outside.write_text('{"timestamp":"2026-01-01T00:00:00Z"}\n', encoding="utf-8")
            result = EvidenceVault(str(root)).timeline_jsonl(["../outside.jsonl"])
            self.assertEqual(result["event_count"], 0)
            self.assertEqual(len(result["rejected"]), 1)


    def test_assistant_routes_domain_ioc_and_forensic_timeline_without_model(self):
        from altron.assistant import AltronTaskAssistant
        from altron.protection import ProtectionPlanner
        from altron.redteam import RedTeamScope

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = AltronPolicy(str(root / "policy.json"))
            brain = AltronBrain(policy, str(root / "audit.jsonl"), str(root / "incidents.sqlite3"))
            evidence_root = root / "evidence"
            evidence_root.mkdir()
            (evidence_root / "events.jsonl").write_text(
                '{"timestamp":"2026-01-01T00:00:00Z","event":"alert","msg":"test"}\n',
                encoding="utf-8",
            )
            evidence = EvidenceVault(str(evidence_root))
            intel = ThreatIntelStore(str(root / "intel.sqlite3"))
            intel.add_indicator("example.com", "unit-test", 80, 3600)
            assistant = AltronTaskAssistant(
                lambda: {"ai_provider": "ollama", "ollama_base_url": "https://invalid", "ollama_model": "test"},
                brain, evidence, intel, RedTeamScope([]), ProtectionPlanner(),
            )
            try:
                lookup = assistant.handle("lookup IOC example.com")
                self.assertEqual(lookup["result"]["reputation"], "listed")
                timeline = assistant.handle("show forensic timeline events.jsonl")
                self.assertEqual(timeline["result"]["event_count"], 1)
                correlation = assistant.handle("show correlation report")
                self.assertEqual(correlation["intent"], "correlation_latest")
            finally:
                brain.store.close()


if __name__ == "__main__":
    unittest.main()
