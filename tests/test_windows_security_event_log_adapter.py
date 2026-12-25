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
            event_record(4663, self.inserts(4624), 1, self.now),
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


    def test_parses_process_creation_event_without_command_line_or_account_names(self):
        inserts = ["-"] * 15
        inserts[1] = "CORP\\alice"
        inserts[5] = r"C:\\Windows\\System32\\cmd.exe"
        inserts[8] = "cmd.exe /c echo PRIVATE_COMMAND_ARGUMENT"
        inserts[13] = r"C:\\Windows\\explorer.exe"
        record = event_record(4688, inserts, 500, self.now)
        adapter = WindowsSecurityEventLogAdapter(
            event_reader=lambda: [record], clock=lambda: self.now,
        )
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            result = adapter.collect(host_id="private-windows-host")
        self.assertEqual(result["events_parsed"], 1)
        event = result["events"][0]
        self.assertEqual(event["event_type"], "process")
        self.assertEqual(event["process_name"], "cmd.exe")
        self.assertEqual(event["parent_process"], "explorer.exe")
        self.assertEqual(event["action"], "process_start")
        self.assertEqual(event["source_type"], "endpoint")
        self.assertNotIn("alice", str(result))
        self.assertNotIn("PRIVATE_COMMAND_ARGUMENT", str(result))
        self.assertNotIn("private-windows-host", str(result))

    def test_native_reader_reads_bounded_security_and_system_channels(self):
        system_record = event_record(
            7045, ["service", r"C:\\Windows\\System32\\example.exe", "type", "auto", "account"],
            700, self.now,
        )
        opened = []
        closed = []
        reads = {"System": 0}

        class FakeWin32EventLog:
            EVENTLOG_BACKWARDS_READ = 1
            EVENTLOG_SEQUENTIAL_READ = 2

            @staticmethod
            def OpenEventLog(_server, channel):
                opened.append(channel)
                return channel

            @staticmethod
            def ReadEventLog(handle, _flags, _offset):
                if handle == "System" and reads["System"] == 0:
                    reads["System"] += 1
                    return [system_record]
                return []

            @staticmethod
            def CloseEventLog(handle):
                closed.append(handle)

        adapter = WindowsSecurityEventLogAdapter(clock=lambda: self.now)
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            with patch.dict("sys.modules", {"win32evtlog": FakeWin32EventLog}):
                reader_result = adapter._read_windows_events()
        self.assertEqual(opened, ["Security", "System"])
        self.assertEqual(closed, ["Security", "System"])
        self.assertEqual(reader_result["records"], [system_record])
        self.assertEqual(reader_result["channels"], {
            "Security": "available", "System": "available",
        })

    def test_optional_system_channel_denial_is_reported_without_losing_security_events(self):
        security_record = event_record(4624, self.inserts(4624), 800, self.now)
        reads = {"Security": 0}

        class FakeWin32EventLog:
            EVENTLOG_BACKWARDS_READ = 1
            EVENTLOG_SEQUENTIAL_READ = 2

            @staticmethod
            def OpenEventLog(_server, channel):
                if channel == "System":
                    raise PermissionError("private channel detail")
                return channel

            @staticmethod
            def ReadEventLog(handle, _flags, _offset):
                if handle == "Security" and reads["Security"] == 0:
                    reads["Security"] += 1
                    return [security_record]
                return []

            @staticmethod
            def CloseEventLog(_handle):
                return None

        adapter = WindowsSecurityEventLogAdapter(clock=lambda: self.now)
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            with patch.dict("sys.modules", {"win32evtlog": FakeWin32EventLog}):
                result = adapter.collect()
        self.assertTrue(result["available"])
        self.assertEqual(result["events_parsed"], 1)
        self.assertEqual(result["channels"]["Security"], "available")
        self.assertEqual(result["channels"]["System"], "unavailable_or_denied")
        self.assertNotIn("private channel detail", str(result))

    def test_parses_service_install_event_without_retaining_service_details(self):
        record = event_record(
            7045,
            ["SensitiveServiceName", r"C:\\Program Files\\PrivateVendor\\agent.exe",
             "user mode", "auto start", "CORP\\svc-private"],
            7045,
            self.now,
        )
        adapter = WindowsSecurityEventLogAdapter(
            event_reader=lambda: [record], clock=lambda: self.now,
        )
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            result = adapter.collect(host_id="private-windows-host")
        self.assertEqual(result["events_parsed"], 1)
        event = result["events"][0]
        self.assertEqual(event["event_type"], "process")
        self.assertEqual(event["action"], "service_created")
        self.assertEqual(event["source"], "windows_system_log")
        self.assertEqual(event["process_name"], "service")
        self.assertNotIn("SensitiveServiceName", str(result))
        self.assertNotIn("PrivateVendor", str(result))
        self.assertNotIn("svc-private", str(result))
        self.assertNotIn("private-windows-host", str(result))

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
