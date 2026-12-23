import sqlite3
import tempfile
import unittest
from pathlib import Path

from altron.brain import AltronBrain, AltronPolicy
from altron.correlation import CorrelationEngine
from altron.correlation_store import CorrelationStore


class PersistentCorrelationTests(unittest.TestCase):
    def test_event_window_survives_engine_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "correlation.sqlite3")
            first = CorrelationEngine(store=CorrelationStore(path), clock=lambda: 1000.0)
            self.assertIsNone(first.correlate({
                "id": "scan-1", "source_ip": "203.0.113.10",
                "category": "Port Scan", "signature": "TCP port scan",
            }))
            restarted = CorrelationEngine(store=CorrelationStore(path), clock=lambda: 1012.0)
            result = restarted.correlate({
                "id": "exploit-1", "source_ip": "203.0.113.10",
                "category": "SQLi", "signature": "SQL injection attempt",
            })
            self.assertIsNotNone(result)
            self.assertEqual(result["rule"], "recon_then_exploit")
            self.assertEqual(result["evidence_ids"], ["scan-1", "exploit-1"])
            self.assertEqual(restarted.status()["state"], "persistent")

    def test_events_expire_after_configured_window_even_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "correlation.sqlite3")
            CorrelationEngine(window_seconds=60, store=CorrelationStore(path),
                              clock=lambda: 1000.0).correlate({
                "id": "old", "source_ip": "203.0.113.11", "category": "Port Scan",
            })
            restarted = CorrelationEngine(window_seconds=60, store=CorrelationStore(path),
                                          clock=lambda: 1061.0)
            self.assertIsNone(restarted.correlate({
                "id": "new", "source_ip": "203.0.113.11", "category": "SQLi",
            }))
            self.assertEqual(restarted.status()["tracked_events"], 1)

    def test_shared_database_correlates_across_engine_instances(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "correlation.sqlite3")
            one = CorrelationEngine(store=CorrelationStore(path), clock=lambda: 2000.0)
            two = CorrelationEngine(store=CorrelationStore(path), clock=lambda: 2001.0)
            one.correlate({"id": "scan", "source_ip": "203.0.113.12", "category": "Port Scan"})
            result = two.correlate({"id": "exploit", "source_ip": "203.0.113.12", "category": "SQLi"})
            self.assertEqual(result["rule"], "recon_then_exploit")

    def test_duplicate_events_are_suppressed_across_instances(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "correlation.sqlite3")
            one = CorrelationEngine(store=CorrelationStore(path), clock=lambda: 3000.0)
            two = CorrelationEngine(store=CorrelationStore(path), clock=lambda: 3001.0)
            event = {"id": "same", "source_ip": "203.0.113.13",
                     "category": "Port Scan", "signature": "same signature"}
            one.correlate(event)
            two.correlate(event)
            self.assertEqual(two.status()["tracked_events"], 1)

    def test_storage_bounds_and_clear(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "correlation.sqlite3")
            store = CorrelationStore(path)
            engine = CorrelationEngine(store=store, max_sources=32,
                                       max_events_per_source=10, clock=lambda: 4000.0)
            for index in range(40):
                engine.correlate({
                    "id": f"event-{index}", "source_ip": f"198.51.100.{index + 1}",
                    "category": "Port Scan", "signature": f"signature-{index}",
                })
            status = engine.status()
            self.assertLessEqual(status["tracked_sources"], 32)
            self.assertLessEqual(status["tracked_events"], 320)
            engine.clear()
            self.assertEqual(engine.status()["tracked_events"], 0)

    def test_sensitive_signature_values_are_not_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "correlation.sqlite3")
            store = CorrelationStore(path)
            engine = CorrelationEngine(store=store, clock=lambda: 5000.0)
            engine.correlate({
                "id": "event", "source_ip": "203.0.113.14", "category": "SQLi",
                "signature": "SQLi token=super-secret-value",
            })
            with sqlite3.connect(path) as db:
                row = db.execute("SELECT signature FROM correlation_events").fetchone()
            self.assertNotIn("super-secret-value", row[0])
            self.assertIn("[REDACTED]", row[0])


    def test_brain_default_store_survives_application_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy = AltronPolicy(str(root / "policy.json"))
            incident_path = str(root / "incidents.sqlite3")
            first = AltronBrain(
                policy, str(root / "audit.jsonl"), incident_path
            )
            first.ingest_incident({
                "id": "brain-scan", "source_ip": "203.0.113.15",
                "category": "Port Scan", "signature": "TCP port scan",
                "severity": "MEDIUM", "threat_score": 30,
            })
            first.store.close()

            restarted = AltronBrain(
                policy, str(root / "audit.jsonl"), incident_path
            )
            try:
                second = restarted.ingest_incident({
                    "id": "brain-exploit", "source_ip": "203.0.113.15",
                    "category": "SQLi", "signature": "SQL injection attempt",
                    "severity": "MEDIUM", "threat_score": 40,
                })
                self.assertEqual(second["correlation"]["rule"], "recon_then_exploit")
                self.assertEqual(restarted.status()["correlation"]["state"], "persistent")
            finally:
                restarted.store.close()


if __name__ == "__main__":
    unittest.main()
