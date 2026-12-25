import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from altron.telemetry_adapters import EndpointTelemetryAdapter, LinuxAuditLogAdapter


class LinuxAuditLogAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "audit.log"
        self.now = datetime.now(timezone.utc)
        self.epoch = f"{self.now.timestamp():.3f}"

    def tearDown(self):
        self.temp.cleanup()

    def _record(self, record_type, serial, payload=""):
        return f"type={record_type} msg=audit({self.epoch}:{serial}): {payload}\n"

    def test_parses_process_start_and_file_delete_without_retaining_paths(self):
        content = "".join([
            self._record(
                "SYSCALL", 100,
                'arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=200 '
                'auid=1000 uid=1000 comm="python3" exe="/usr/bin/python3"',
            ),
            self._record("EOE", 100),
            self._record(
                "SYSCALL", 101,
                'arch=c000003e syscall=87 success=yes exit=0 ppid=1 pid=201 '
                'auid=1000 uid=1000 comm="rm" exe="/usr/bin/rm"',
            ),
            self._record(
                "PATH", 101,
                'item=0 name="/tmp/private report.txt" inode=123 nametype=DELETE',
            ),
            self._record("EOE", 101),
        ])
        self.path.write_text(content, encoding="utf-8")
        adapter = LinuxAuditLogAdapter(
            paths=[str(self.path)], clock=lambda: self.now,
        )
        with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
            result = adapter.collect(host_id="lab-host")
        self.assertTrue(result["available"])
        self.assertEqual(result["records_read"], 5)
        self.assertEqual(result["events_parsed"], 2)
        process = next(item for item in result["events"] if item["event_type"] == "process")
        file_event = next(item for item in result["events"] if item["event_type"] == "file")
        self.assertEqual(process["process_name"], "python3")
        self.assertEqual(process["action"], "process_start")
        self.assertEqual(file_event["operation"], "delete")
        self.assertEqual(file_event["file_count"], 1)
        serialized_events = str(result["events"])
        self.assertNotIn("private", serialized_events)
        self.assertNotIn("/usr/bin/python3", serialized_events)
        self.assertNotIn("/usr/bin/rm", serialized_events)
        self.assertNotIn("/tmp/private report.txt", serialized_events)
        event_fields = {key for item in result["events"] for key in item}
        self.assertFalse(
            {"uid", "auid", "inode", "file_path", "executable", "command_line"}
            & event_fields
        )
        self.assertFalse(result["raw_records_retained"])

    def test_incremental_cursor_does_not_reprocess_previous_records(self):
        self.path.write_text(
            self._record(
                "SYSCALL", 200,
                'arch=c000003e syscall=59 success=yes pid=300 comm="bash" exe="/bin/bash"',
            ) + self._record("EOE", 200),
            encoding="utf-8",
        )
        adapter = LinuxAuditLogAdapter(paths=[str(self.path)], clock=lambda: self.now)
        with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
            first = adapter.collect()
            second = adapter.collect()
        self.assertEqual(first["events_parsed"], 1)
        self.assertEqual(second["events"], [])

        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(
                self._record(
                    "SYSCALL", 201,
                    'arch=c000003e syscall=59 success=yes pid=301 comm="python" exe="/usr/bin/python"',
                )
            )
            handle.write(self._record("EOE", 201))
        with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
            third = adapter.collect()
        self.assertEqual(third["events_parsed"], 1)
        self.assertEqual(third["events"][0]["process_name"], "python")


    def test_endpoint_adapter_submits_audit_process_and_file_events(self):
        class FakeEndpointIntel:
            def scan_processes(self, limit):
                return {"snapshot": {"available": False}, "process_observations": []}

            def network_snapshot(self, limit):
                return {"available": False, "connections": []}

        class FakeAuth:
            def collect(self, host_id=None):
                return {"available": True, "events": [], "records_read": 0}

        class FakeAudit:
            def collect(self, host_id=None):
                return {
                    "available": True,
                    "records_read": 3,
                    "events_parsed": 2,
                    "pending_groups": 0,
                    "events": [
                        {"event_id": "audit-process", "event_type": "process"},
                        {"event_id": "audit-file", "event_type": "file"},
                    ],
                }

        class FakeBrain:
            def __init__(self):
                self.events = []

            def analyze_telemetry_event(self, event):
                self.events.append(event)
                return {"accepted": True, "findings": [], "linked_incidents": []}

        brain = FakeBrain()
        adapter = EndpointTelemetryAdapter(
            FakeEndpointIntel(), brain,
            host_name=lambda: "lab-host",
            platform_name=lambda: "Linux",
            auth_log=FakeAuth(),
            audit_log=FakeAudit(),
        )
        with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
            report = adapter.collect()
        self.assertEqual(report["audit_scan"]["process_events_analyzed"], 1)
        self.assertEqual(report["audit_scan"]["file_events_analyzed"], 1)
        self.assertEqual(len(brain.events), 2)
        self.assertEqual(report["authority"], "advisory_only")

    def test_symlink_and_non_linux_sources_are_not_read(self):
        real = Path(self.temp.name) / "real.log"
        real.write_text(self._record("EOE", 1), encoding="utf-8")
        link = Path(self.temp.name) / "audit-link.log"
        link.symlink_to(real)
        symlink_adapter = LinuxAuditLogAdapter(paths=[str(link)])
        with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
            symlink_result = symlink_adapter.collect()
        self.assertFalse(symlink_result["available"])

        adapter = LinuxAuditLogAdapter(paths=[str(real)])
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            windows_result = adapter.collect()
        self.assertFalse(windows_result["available"])
        self.assertEqual(windows_result["events"], [])

    def test_shipped_auditd_rules_are_narrow_and_non_destructive(self):
        rules_path = Path(__file__).resolve().parents[1] / "deploy" / "auditd" / "50-ultron-exec.rules"
        lines = [
            line.strip() for line in rules_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertTrue(line.startswith("-a always,exit "))
            self.assertIn("-S execve,execveat", line)
            self.assertIn("-F key=ultron_exec", line)
            self.assertNotIn("-D", line)
            self.assertNotIn("-e ", line)
            self.assertNotIn("never", line)
        self.assertEqual({line.split("-F arch=", 1)[1].split()[0] for line in lines},
                         {"b64", "b32"})

    def test_stale_audit_records_are_ignored(self):
        stale_epoch = f"{self.now.timestamp() - 3600:.3f}"
        content = (
            f"type=SYSCALL msg=audit({stale_epoch}:300): "
            'arch=c000003e syscall=59 success=yes pid=400 comm="bash" exe="/bin/bash"\n'
            f"type=EOE msg=audit({stale_epoch}:300): \n"
        )
        self.path.write_text(content, encoding="utf-8")
        adapter = LinuxAuditLogAdapter(paths=[str(self.path)], clock=lambda: self.now)
        with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
            result = adapter.collect()
        self.assertEqual(result["events"], [])


if __name__ == "__main__":
    unittest.main()
