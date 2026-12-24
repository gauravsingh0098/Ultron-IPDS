import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from altron.telemetry_adapters import WindowsSecurityEventLogAdapter
from altron.detection_intelligence import DetectionIntelligence


def event_record(event_id, inserts, record_number=1, observed_at=None):
    return SimpleNamespace(
        EventID=event_id,
        StringInserts=inserts,
        RecordNumber=record_number,
        TimeGenerated=observed_at or datetime.now(timezone.utc),
    )


class WindowsSecurityEventLogAdapterTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)

    @staticmethod
    def inserts(event_id, username="alice", domain="CORP", logon_type="3",
                address="203.0.113.20"):
        values = ["-"] * (20 if event_id == 4624 else 21)
        values[5] = username
        values[6] = domain
        values[8 if event_id == 4624 else 10] = logon_type
        values[18 if event_id == 4624 else 19] = address
        return values

    def test_parses_success_and_failure_without_retaining_account_names(self):
        records = [
            event_record(4624, self.inserts(4624), 100, self.now),
            event_record(4625, self.inserts(4625, username="bob", address="198.51.100.8"), 101, self.now),
        ]
        adapter = WindowsSecurityEventLogAdapter(event_reader=lambda: records,
                                                 clock=lambda: self.now)
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            result = adapter.collect(host_id="private-windows-host")

        self.assertTrue(result["available"])
        self.assertEqual(result["records_read"], 2)
        self.assertEqual(result["events_parsed"], 2)
        self.assertEqual([item["outcome"] for item in result["events"]], ["success", "failure"])
        self.assertEqual(result["events"][0]["source"], "windows_security_log")
        self.assertTrue(result["events"][0]["remote"])
        self.assertEqual(result["events"][0]["source_ip"], "203.0.113.20")
        self.assertNotIn("alice", str(result))
        self.assertNotIn("bob", str(result))
        self.assertNotIn("CORP", str(result))
        self.assertNotIn("private-windows-host", str(result))
        self.assertTrue(result["events"][0]["identity_ref"].startswith("identity-"))

    def test_ignores_non_logon_events_stale_records_and_invalid_addresses(self):
        stale = self.now - timedelta(hours=1)
        records = [
            event_record(4688, self.inserts(4624), 1, self.now),
            event_record(4624, self.inserts(4624), 2, stale),
            event_record(4624, self.inserts(4624, address="not-an-ip"), 3, self.now),
        ]
        adapter = WindowsSecurityEventLogAdapter(event_reader=lambda: records,
                                                 clock=lambda: self.now)
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            result = adapter.collect()
        self.assertEqual(result["events_parsed"], 1)
        self.assertIsNone(result["events"][0]["source_ip"])
        self.assertEqual(result["events_skipped"], 1)

    def test_limits_records_and_fails_closed_when_reader_errors(self):
        records = [event_record(4624, self.inserts(4624), index, self.now)
                   for index in range(WindowsSecurityEventLogAdapter.MAX_RECORDS + 20)]
        adapter = WindowsSecurityEventLogAdapter(event_reader=lambda: records,
                                                 clock=lambda: self.now)
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            result = adapter.collect()
        self.assertEqual(result["records_read"], WindowsSecurityEventLogAdapter.MAX_RECORDS)
        self.assertEqual(len(result["events"]), WindowsSecurityEventLogAdapter.MAX_RECORDS)

        failed = WindowsSecurityEventLogAdapter(
            event_reader=lambda: (_ for _ in ()).throw(PermissionError("private details")),
            clock=lambda: self.now,
        )
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            unavailable = failed.collect()
        self.assertFalse(unavailable["available"])
        self.assertEqual(unavailable["events"], [])
        self.assertNotIn("private details", str(unavailable))

    def test_normalized_detector_preserves_windows_source_provenance(self):
        event = {
            "event_id": "winevent-provenance",
            "event_type": "authentication",
            "observed_at": self.now.isoformat(),
            "host_id": "host-pseudonym",
            "source": "windows_security_log",
            "source_type": "identity",
            "parse_quality": 90,
            "identity_ref": "identity-pseudonym",
            "source_ip": "203.0.113.20",
            "outcome": "failure",
            "remote": True,
            "action": "login",
        }
        normalized = DetectionIntelligence.normalize_event(event)
        self.assertEqual(normalized["source"], "windows_security_log")
        self.assertEqual(normalized["source_type"], "identity")

    def test_non_windows_platform_reports_source_unavailable(self):
        adapter = WindowsSecurityEventLogAdapter(event_reader=lambda: [])
        with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
            result = adapter.collect()
        self.assertFalse(result["available"])
        self.assertEqual(result["events"], [])


if __name__ == "__main__":
    unittest.main()
