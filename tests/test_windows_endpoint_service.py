import unittest
from unittest.mock import patch

from scripts.run_endpoint_telemetry_windows import (
    _safe_service_summary,
    build_service_class,
)


class FakeServiceFramework:
    def __init__(self, args):
        self.args = args
        self.reported_statuses = []

    def ReportServiceStatus(self, status):
        self.reported_statuses.append(status)


class FakeWin32Event:
    WAIT_OBJECT_0 = 0
    WAIT_TIMEOUT = 258

    def __init__(self, wait_results=None):
        self.wait_results = list(wait_results or [])
        self.event = object()
        self.set_called = False

    def CreateEvent(self, *args):
        return self.event

    def SetEvent(self, event):
        self.set_called = event is self.event

    def WaitForSingleObject(self, event, timeout):
        if self.wait_results:
            return self.wait_results.pop(0)
        return self.WAIT_OBJECT_0


class FakeServiceManager:
    def __init__(self):
        self.information = []
        self.errors = []

    def LogInfoMsg(self, message):
        self.information.append(message)

    def LogErrorMsg(self, message):
        self.errors.append(message)


class WindowsEndpointServiceTests(unittest.TestCase):
    def _service_class(self, event, manager):
        class ServiceUtil:
            ServiceFramework = FakeServiceFramework

        class ServiceConstants:
            SERVICE_STOP_PENDING = 3

        return build_service_class(
            manager, event, ServiceConstants, ServiceUtil
        )

    def test_service_stop_signals_wait_loop_and_reports_pending(self):
        event = FakeWin32Event()
        manager = FakeServiceManager()
        service_class = self._service_class(event, manager)
        service = service_class([])
        service.SvcStop()
        self.assertTrue(event.set_called)
        self.assertEqual(service.reported_statuses, [3])

    def test_service_runs_existing_worker_and_logs_only_safe_health_summary(self):
        event = FakeWin32Event([
            FakeWin32Event.WAIT_TIMEOUT,
            FakeWin32Event.WAIT_OBJECT_0,
        ])
        manager = FakeServiceManager()
        service_class = self._service_class(event, manager)
        service = service_class([])
        lifecycle = {"started": False, "stopped": False, "closed": False}

        class Brain:
            def close(self):
                lifecycle["closed"] = True

        class Worker:
            def __init__(self, adapter, interval_seconds):
                self.adapter = adapter
                self.interval_seconds = interval_seconds

            def start(self):
                lifecycle["started"] = True

            def status(self):
                return {
                    "cycles": 1,
                    "failures": 0,
                    "health_state": "healthy",
                    "last_success_at": "2026-12-28T12:00:00+00:00",
                    "last_summary": {
                        "source_health": {
                            "endpoint_process": {
                                "state": "healthy",
                                "events_analyzed": 2,
                                "private_detail": "must not enter event log",
                            },
                        },
                    },
                }

            def stop(self, timeout_seconds):
                lifecycle["stopped"] = True
                return {"stop_timed_out": False}

        with patch("run_endpoint_telemetry.build_endpoint_runtime",
                   return_value=(Brain(), object(), object())), patch(
            "altron.telemetry_adapters.EndpointTelemetryWorker", Worker
        ):
            service._run_collector()

        self.assertTrue(lifecycle["started"])
        self.assertTrue(lifecycle["stopped"])
        self.assertTrue(lifecycle["closed"])
        self.assertTrue(any("ULTRON endpoint telemetry:" in line for line in manager.information))
        self.assertTrue(any("endpoint_process" in line for line in manager.information))
        self.assertNotIn("must not enter event log", str(manager.information))
        self.assertFalse(manager.errors)

    def test_safe_summary_bounds_counters_and_excludes_private_fields(self):
        summary = _safe_service_summary({
            "health_state": "degraded",
            "cycles": "not-a-number",
            "failures": -10,
            "last_success_at": "2026-12-28T12:00:00+00:00",
            "last_summary": {
                "source_health": {
                    "endpoint_process": {
                        "state": "healthy",
                        "events_analyzed": "bad",
                        "private_detail": "sensitive",
                    },
                },
                "exception": "private error",
            },
        })
        self.assertEqual(summary["cycles"], 0)
        self.assertEqual(summary["failures"], 0)
        self.assertEqual(
            summary["source_health"]["endpoint_process"]["events_analyzed"], 0
        )
        self.assertNotIn("sensitive", str(summary))
        self.assertNotIn("private error", str(summary))
        self.assertFalse(summary["response_actions_performed"])


if __name__ == "__main__":
    unittest.main()
