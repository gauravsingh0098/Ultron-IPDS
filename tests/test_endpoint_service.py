import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.run_endpoint_telemetry import (
    _prepare_state_dir,
    _run_with_existing_runtime,
    build_endpoint_runtime,
    safe_summary,
)


class EndpointServiceRunnerTests(unittest.TestCase):
    def test_state_directory_is_private_and_absolute(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "state"
            result = _prepare_state_dir(target)
            self.assertTrue(result.is_absolute())
            self.assertTrue(result.is_dir())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(result.stat().st_mode), 0o700)

    @unittest.skipUnless(os.name == "posix", "POSIX symlink protections")
    def test_state_directory_rejects_symlink_components(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlinks"):
                _prepare_state_dir(link / "state")

    def test_safe_summary_excludes_identity_and_raw_event_content(self):
        result = safe_summary({
            "status": "collected",
            "platform": "Linux",
            "findings": [{"finding_id": "f1"}],
            "linked_incidents": [{"incident_id": "i1"}],
            "errors": [],
            "process_scan": {"available": True, "observations": 3},
            "source_health": {
                "endpoint_process": {
                    "state": "healthy", "events_analyzed": 3,
                    "private_detail": "must not be copied",
                },
            },
            "events": [{"identity_ref": "private-user", "command_line": "secret"}],
        })
        self.assertEqual(result["findings"], 1)
        self.assertEqual(result["scans"]["process_scan"]["observations"], 3)
        self.assertEqual(
            result["source_health"]["endpoint_process"]["events_analyzed"], 3
        )
        self.assertNotIn("must not be copied", str(result))
        self.assertNotIn("private-user", str(result))
        self.assertNotIn("secret", str(result))
        self.assertFalse(result["response_actions_performed"])

    def test_safe_summary_handles_missing_or_malformed_collections(self):
        result = safe_summary({
            "findings": None,
            "linked_incidents": "not-a-list",
            "errors": {},
            "source_health": {
                "broken": {"state": "healthy", "events_analyzed": "not-a-number"},
            },
        })
        self.assertEqual(result["findings"], 0)
        self.assertEqual(result["source_health"]["broken"]["events_analyzed"], 0)
        self.assertEqual(result["linked_incidents"], 0)
        self.assertEqual(result["errors"], 0)

    def test_runtime_builds_private_state_and_disabled_default_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "runtime"
            brain, store, adapter = build_endpoint_runtime(state)
            try:
                self.assertEqual(adapter.status()["mode"], "operator_triggered_read_only")
                self.assertFalse(brain.policy.get()["enabled"])
                self.assertEqual(brain.policy.get()["automation_level"], "assisted")
                self.assertTrue((state / "ultron_endpoint.sqlite3").is_file())
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o700)
            finally:
                brain.close()

    def test_service_runner_stops_when_signal_event_is_set(self):
        stopped = threading.Event()
        stopped.set()
        with patch("altron.telemetry_adapters.EndpointTelemetryWorker") as worker_type:
            worker = worker_type.return_value
            worker.status.return_value = {"running": False}
            worker.stop.return_value = {"running": False, "stop_timed_out": False}
            from scripts.run_endpoint_telemetry import _run_with_existing_runtime
            self.assertTrue(_run_with_existing_runtime(object(), 5, stopped))
            worker.start.assert_called_once()
            worker.stop.assert_called_once_with(timeout_seconds=10)

    def test_once_mode_prints_only_safe_counters_and_closes_brain(self):
        import contextlib
        import io
        import json
        from scripts import run_endpoint_telemetry

        class FakeBrain:
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        class FakeAdapter:
            def collect(self):
                return {
                    "status": "collected",
                    "platform": "Linux",
                    "findings": [{"finding_id": "finding-1"}],
                    "linked_incidents": [],
                    "errors": [],
                    "events": [{"identity_ref": "private-identity", "command_line": "secret"}],
                }

        brain = FakeBrain()
        output = io.StringIO()
        with patch.object(run_endpoint_telemetry, "build_endpoint_runtime",
                          return_value=(brain, object(), FakeAdapter())):
            with contextlib.redirect_stdout(output):
                code = run_endpoint_telemetry.main(["--state-dir", "unused", "--once"])
        self.assertEqual(code, 0)
        self.assertTrue(brain.closed)
        report = json.loads(output.getvalue())
        self.assertEqual(report["findings"], 1)
        self.assertNotIn("private-identity", output.getvalue())
        self.assertNotIn("secret", output.getvalue())

    def test_systemd_template_is_hardened_and_checks_script_existence(self):
        unit_path = Path(__file__).resolve().parents[1] / "deploy" / "systemd" / "ultron-endpoint-telemetry.service"
        unit = unit_path.read_text(encoding="utf-8")
        self.assertIn("DynamicUser=yes", unit)
        self.assertIn("NoNewPrivileges=yes", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("CapabilityBoundingSet=", unit)
        self.assertIn("IPAddressDeny=any", unit)
        self.assertIn("ConditionPathExists=/opt/ultron-ipds/scripts/run_endpoint_telemetry.py", unit)
        self.assertNotIn("ConditionPathIsExecutable=/opt/ultron-ipds/scripts/run_endpoint_telemetry.py", unit)

    def test_state_directory_rejects_regular_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "not-a-directory"
            target.write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                _prepare_state_dir(target)


if __name__ == "__main__":
    unittest.main()
