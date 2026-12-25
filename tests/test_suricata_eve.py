import json
import tempfile
import unittest
from pathlib import Path

from altron.detection_intelligence import DetectionIntelligence
from altron.suricata_eve import MAX_EVENTS, MAX_INPUT_BYTES, SuricataEVEAdapter


def eve_alert(**overrides):
    record = {
        "timestamp": "2026-12-25T07:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "203.0.113.10",
        "src_port": 43122,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        "app_proto": "tls",
        "alert": {
            "signature_id": 2024001,
            "signature": "Sensitive signature text must not be retained",
            "category": "Potentially Bad Traffic",
            "severity": 1,
        },
        "payload": "PRIVATE_PACKET_PAYLOAD",
    }
    record.update(overrides)
    return record


class SuricataEVEAdapterTests(unittest.TestCase):
    def test_parses_alert_metadata_only_and_never_retains_payload_or_signature(self):
        result = SuricataEVEAdapter.parse(json.dumps(eve_alert()))
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["provider"], "suricata_eve")
        self.assertFalse(result["raw_records_retained"])
        self.assertFalse(result["payloads_retained"])
        self.assertFalse(result["signature_text_retained"])
        event = result["events"][0]
        self.assertEqual(event["event_type"], "network")
        self.assertEqual(event["source"], "suricata_eve")
        self.assertEqual(event["source_type"], "network")
        self.assertEqual(event["protocol"], "https")
        self.assertEqual(event["alert_signature_id"], 2024001)
        self.assertEqual(event["alert_severity"], 1)
        self.assertNotIn("PRIVATE_PACKET_PAYLOAD", json.dumps(result))
        self.assertNotIn("Sensitive signature text", json.dumps(result))
        self.assertNotIn("Potentially Bad Traffic", json.dumps(result))

    def test_accepts_icmp_alerts_with_zero_transport_ports(self):
        result = SuricataEVEAdapter.parse(json.dumps(eve_alert(
            src_port=0,
            dest_port=0,
            proto="ICMP",
            app_proto="",
        )))
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["events"][0]["protocol"], "icmp")
        self.assertIsNone(result["events"][0]["destination_port"])

    def test_unknown_application_protocol_falls_back_to_transport_protocol(self):
        result = SuricataEVEAdapter.parse(json.dumps(eve_alert(app_proto="ssh")))
        self.assertEqual(result["events"][0]["protocol"], "tcp")

    def test_ignores_non_alert_event_types(self):
        result = SuricataEVEAdapter.parse("\n".join([
            json.dumps(eve_alert()),
            json.dumps({
                "timestamp": "2026-12-25T07:00:00Z",
                "event_type": "http",
                "http": {"url": "/private/path"},
                "payload": "must-not-be-returned",
            }),
        ]))
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["ignored_non_alert"], 1)
        self.assertNotIn("private/path", json.dumps(result))
        self.assertNotIn("must-not-be-returned", json.dumps(result))

    def test_rejects_invalid_alert_fields_and_timezone(self):
        bad_records = [
            eve_alert(src_ip="not-an-ip"),
            eve_alert(timestamp="2026-12-25T07:00:00"),
            eve_alert(alert={"signature_id": 1.5, "severity": 1}),
            eve_alert(alert={"signature_id": 1, "severity": 4}),
            eve_alert(alert={"signature_id": 123}),
            eve_alert(dest_port=65536),
            eve_alert(dest_port=False),
        ]
        result = SuricataEVEAdapter.parse("\n".join(map(json.dumps, bad_records)))
        self.assertEqual(result["accepted"], 0)
        self.assertEqual(result["rejected"], len(bad_records))

    def test_duplicate_alerts_are_deduplicated(self):
        record = eve_alert()
        result = SuricataEVEAdapter.parse("\n".join([
            json.dumps(record), json.dumps(record)
        ]))
        self.assertEqual(result["accepted"], 1)

    def test_event_and_input_bounds_are_enforced(self):
        records = [
            json.dumps(eve_alert(alert={"signature_id": 2024001 + index, "severity": 1}))
            for index in range(MAX_EVENTS + 5)
        ]
        result = SuricataEVEAdapter.parse("\n".join(records))
        self.assertEqual(result["accepted"], MAX_EVENTS)
        self.assertEqual(result["lines_read"], MAX_EVENTS)
        self.assertTrue(result["truncated"])
        with self.assertRaises(ValueError):
            SuricataEVEAdapter.parse(b"x" * (MAX_INPUT_BYTES + 1))

    def test_local_file_reader_rejects_symlinks_and_reads_regular_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "eve.jsonl"
            source.write_text(json.dumps(eve_alert()), encoding="utf-8")
            result = SuricataEVEAdapter.collect_file(source)
            self.assertEqual(result["accepted"], 1)
            self.assertEqual(result["source_read"], "local_file")
            link = root / "eve-link.jsonl"
            link.symlink_to(source)
            with self.assertRaises(ValueError):
                SuricataEVEAdapter.collect_file(link)

    def test_normalized_suricata_alert_creates_advisory_finding(self):
        parsed = SuricataEVEAdapter.parse(json.dumps(eve_alert()))
        engine = DetectionIntelligence()
        result = engine.analyze(parsed["events"][0])
        self.assertTrue(result["accepted"])
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["rule_id"], "ULTRON.SURICATA.EVE_ALERT")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["alert_signature_id"], 2024001)
        self.assertEqual(finding["authority"], "advisory_only")


if __name__ == "__main__":
    unittest.main()
