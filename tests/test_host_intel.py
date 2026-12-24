import unittest
from types import SimpleNamespace
from unittest.mock import patch

from altron.host_intel import HostTelemetryCollector


class HostTelemetryCollectorTests(unittest.TestCase):
    def test_snapshot_collects_parent_process_name_without_command_line_or_path(self):
        try:
            import psutil
        except ImportError:
            self.skipTest("psutil is not installed")

        class FakeProcess:
            info = {
                "pid": 42, "name": "powershell.exe", "status": "running",
                "create_time": 1798106340.0, "ppid": 10,
            }

        with patch("psutil.pids", return_value=[10, 42]), \
             patch("psutil.process_iter", return_value=[FakeProcess()]), \
             patch("psutil.Process", return_value=SimpleNamespace(name=lambda: "winword.exe")), \
             patch("psutil.virtual_memory", return_value=SimpleNamespace(
                 total=1000, available=500, percent=50.0)):
            result = HostTelemetryCollector().collect_snapshot(limit=10)

        process = result["processes"][0]
        self.assertEqual(process["name"], "powershell.exe")
        self.assertEqual(process["parent_name"], "winword.exe")
        self.assertNotIn("cmdline", process)
        self.assertNotIn("exe", process)
        self.assertNotIn("path", process)


if __name__ == "__main__":
    unittest.main()
