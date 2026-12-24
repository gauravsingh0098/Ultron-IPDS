"""Application/backend integration smoke tests.

The desktop window is never constructed; tests exercise the actual backend
objects and packet-ingestion wiring with OS/network side effects mocked.
"""

import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

import app
from detection.signatures_improved import DetectionEngine


class MainDatabaseIntegrationTests(unittest.TestCase):
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(handle)
        self.db = app.Database(self.path)

    def tearDown(self):
        if self.db.conn is not None:
            self.db.close()
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(self.path + suffix)
            except FileNotFoundError:
                pass

    def test_fresh_database_has_versioned_schema(self):
        version = self.db.conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertEqual(version, app.Database.SCHEMA_VERSION)
        tables = {
            row[0] for row in self.db.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertTrue({"alerts", "blocked", "packets"}.issubset(tables))

    def test_legacy_database_receives_missing_columns_and_version(self):
        self.db.close()
        os.unlink(self.path)
        connection = sqlite3.connect(self.path)
        connection.execute(
            "CREATE TABLE alerts ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, src TEXT, dst TEXT, "
            "proto TEXT, dport INTEGER, sid TEXT, msg TEXT, sev TEXT, cat TEXT)"
        )
        connection.commit()
        connection.close()

        self.db = app.Database(self.path)
        columns = {
            row[1] for row in self.db.conn.execute("PRAGMA table_info(alerts)")
        }
        self.assertTrue({
            "score", "action", "payload", "http_path",
            "threat_score", "correlation",
        }.issubset(columns))
        self.assertEqual(
            self.db.conn.execute("PRAGMA user_version").fetchone()[0],
            app.Database.SCHEMA_VERSION,
        )

    def test_newer_schema_is_not_opened_for_downgrade(self):
        self.db.close()
        connection = sqlite3.connect(self.path)
        connection.execute("PRAGMA user_version=99")
        connection.commit()
        connection.close()
        with self.assertRaises(RuntimeError):
            app.Database(self.path)

    def test_packet_and_alert_storage_never_persist_raw_payload_or_query_secrets(self):
        packet = {
            "time": "12:00:00", "src": "198.51.100.41",
            "dst": "203.0.113.10", "proto": "TCP", "sport": 50000,
            "dport": 80, "payload": "password=do-not-store",
        }
        alert = {
            "sid": "3000001", "msg": "test", "sev": "HIGH",
            "cat": "SQLi", "action": "MONITOR", "threat_score": 25,
            "http": {"path": "/login?token=do-not-store"},
        }
        self.db.save_packet(packet)
        self.db.save_alert(packet, alert)
        packet_payload = self.db.conn.execute(
            "SELECT payload FROM packets"
        ).fetchone()[0]
        alert_payload, http_path = self.db.conn.execute(
            "SELECT payload,http_path FROM alerts"
        ).fetchone()
        self.assertNotIn("do-not-store", packet_payload)
        self.assertNotIn("do-not-store", alert_payload)
        self.assertNotIn("token=", http_path)
        self.assertEqual(http_path, "/login")


class ApplicationPipelineIntegrationTests(unittest.TestCase):
    def test_http_parser_extracts_request_metadata(self):
        parsed = app.HTTPParser.parse(
            "POST /login?token=hidden HTTP/1.1\r\n"
            "Host: example.test\r\n"
            "User-Agent: test-agent\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "\r\nusername=analyst"
        )
        self.assertEqual(parsed["method"], "POST")
        self.assertEqual(parsed["path"], "/login?token=hidden")
        self.assertEqual(parsed["body"], "username=analyst")
        self.assertEqual(parsed["headers"]["host"], "example.test")

    def test_capture_worker_routes_packet_to_detection_and_signals(self):
        from scapy.all import IP, TCP, Raw

        tracker = Mock()
        worker = app.CaptureWorker(
            "lo", DetectionEngine(), set(), ip_tracker=tracker
        )
        alerts_seen = []
        packets_seen = []
        worker.signals.alert.connect(
            lambda packet, alerts: alerts_seen.append((packet, alerts))
        )
        worker.signals.packet.connect(packets_seen.append)

        raw = (
            IP(src="198.51.100.42", dst="203.0.113.10")
            / TCP(sport=50001, dport=80)
            / Raw(load=b"<script>alert(1)</script>")
        )
        with patch.object(app, "eve_log") as eve:
            worker._handle(raw)

        tracker.on_packet.assert_called_once_with(
            "198.51.100.42", "203.0.113.10"
        )
        eve.log_traffic.assert_called_once()
        eve.log_alerts.assert_called_once()
        self.assertEqual(len(alerts_seen), 1)
        self.assertEqual(len(packets_seen), 1)
        self.assertIn(
            "3000010", {item["sid"] for item in alerts_seen[0][1]}
        )

    def test_capture_worker_stop_is_safe_before_start(self):
        worker = app.CaptureWorker("lo", DetectionEngine(), set())
        worker.stop()
        self.assertTrue(worker._stop.is_set())

    def test_eve_logger_writes_metadata_without_raw_payload(self):
        handle, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(handle)
        try:
            writer = app.EveLogger(path=path, max_bytes=1_000_000, backup_count=1)
            writer.log_traffic({
                "src": "198.51.100.43", "dst": "203.0.113.10",
                "sport": 50002, "dport": 80, "proto": "TCP",
                "payload": "session=secret-value",
            })
            writer.close()
            with open(path, encoding="utf-8") as stream:
                record = json.loads(stream.readline())
            serialized = json.dumps(record)
            self.assertNotIn("secret-value", serialized)
            self.assertEqual(record["payload_bytes"], len("session=secret-value"))
            self.assertIn("payload_sha256", record)
        finally:
            for suffix in ("", ".1"):
                try:
                    os.unlink(path + suffix)
                except FileNotFoundError:
                    pass


if __name__ == "__main__":
    unittest.main()
