import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from altron.telemetry_adapters import LinuxAuthLogAdapter


class LinuxAuthLogAdapterTests(unittest.TestCase):
    @unittest.skipUnless(__import__("platform").system().lower() == "linux",
                         "Linux authentication log parser is platform-specific")
    def test_incremental_auth_log_parsing_pseudonymizes_identity_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            stamp = datetime.now().strftime("%b %d %H:%M:%S")
            path.write_text(
                f"{stamp} host sshd[100]: Failed password for invalid user alice from 203.0.113.10 port 50001 ssh2\n"
                f"{stamp} host sshd[101]: Accepted publickey for bob from 203.0.113.11 port 50002 ssh2\n",
                encoding="utf-8",
            )
            adapter = LinuxAuthLogAdapter(paths=[str(path)])
            with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
                first = adapter.collect(host_id="private-host")
                second = adapter.collect(host_id="private-host")
                with path.open("a", encoding="utf-8") as handle:
                    handle.write(
                        f"{stamp} host sshd[102]: Failed password for alice from 203.0.113.10 port 50003 ssh2\n"
                    )
                third = adapter.collect(host_id="private-host")
        self.assertTrue(first["available"])
        self.assertEqual(first["events_parsed"], 2)
        self.assertEqual([item["outcome"] for item in first["events"]],
                         ["failure", "success"])
        self.assertNotIn("alice", str(first["events"]))
        self.assertNotIn("bob", str(first["events"]))
        self.assertTrue(first["events"][0]["identity_ref"].startswith("identity-"))
        self.assertEqual(second["events"], [])
        self.assertEqual(third["events_parsed"], 1)
        self.assertNotIn("private-host", str(first["events"]))

    @unittest.skipUnless(__import__("platform").system().lower() == "linux",
                         "Linux authentication log parser is platform-specific")
    def test_stale_auth_events_are_not_backfilled_as_current_activity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text(
                "Jan 01 00:00:00 host sshd[100]: Failed password for alice from 203.0.113.10 port 50001 ssh2\n",
                encoding="utf-8",
            )
            adapter = LinuxAuthLogAdapter(paths=[str(path)])
            with patch("altron.telemetry_adapters.platform.system", return_value="Linux"):
                result = adapter.collect()
        self.assertEqual(result["events"], [])
        self.assertEqual(result["events_skipped_outside_window"], 1)

    def test_non_linux_platform_reports_source_unavailable(self):
        adapter = LinuxAuthLogAdapter(paths=[])
        with patch("altron.telemetry_adapters.platform.system", return_value="Windows"):
            result = adapter.collect()
        self.assertFalse(result["available"])
        self.assertEqual(result["events"], [])


if __name__ == "__main__":
    unittest.main()
