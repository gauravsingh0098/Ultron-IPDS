"""Optional Windows Service Control Manager host for ULTRON endpoint telemetry.

The service runs the existing bounded, read-only collector. It does not install
drivers, change audit policy, open listeners, make cloud calls or perform
response actions. pywin32 is an optional Windows-only dependency.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPOSITORY_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))
SCRIPT_ROOT = Path(__file__).resolve().parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))


def _load_pywin32():
    try:
        import servicemanager
        import win32event
        import win32service
        import win32serviceutil
    except ImportError as exc:
        raise RuntimeError(
            "Windows service hosting requires optional pywin32. "
            "Install it with: py -m pip install pywin32"
        ) from exc
    return servicemanager, win32event, win32service, win32serviceutil


def _safe_count(value) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return max(0, min(int(value), 1_000_000_000))
    except (TypeError, ValueError, OverflowError):
        return 0


def _safe_service_summary(status: dict) -> dict:
    status = status if isinstance(status, dict) else {}
    summary = status.get("last_summary")
    if not isinstance(summary, dict):
        summary = {}
    sources = summary.get("source_health")
    safe_sources = {}
    if isinstance(sources, dict):
        for name, value in list(sources.items())[:16]:
            if not isinstance(value, dict):
                continue
            try:
                count = int(value.get("events_analyzed", 0))
                count = max(0, min(count, 1_000_000_000))
            except (TypeError, ValueError, OverflowError):
                count = 0
            safe_sources[str(name)[:48]] = {
                "state": str(value.get("state", "unknown"))[:24],
                "events_analyzed": count,
            }
    return {
        "health_state": str(status.get("health_state", "unknown"))[:24],
        "cycles": _safe_count(status.get("cycles", 0)),
        "failures": _safe_count(status.get("failures", 0)),
        "last_success_at": str(status.get("last_success_at", ""))[:40],
        "source_health": safe_sources,
        "response_actions_performed": False,
    }


def build_service_class(servicemanager, win32event, win32service, win32serviceutil):
    """Build the service class lazily so importing this module works off Windows."""

    class ULTRONEndpointTelemetryService(win32serviceutil.ServiceFramework):
        _svc_name_ = "ULTRONEndpointTelemetry"
        _svc_display_name_ = "ULTRON Endpoint Telemetry"
        _svc_description_ = (
            "Runs bounded, read-only endpoint telemetry and advisory detections."
        )

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = win32event.CreateEvent(None, 0, 0, None)
            self.worker = None
            self.brain = None

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.stop_event)

        def SvcDoRun(self):
            servicemanager.LogInfoMsg("ULTRON endpoint telemetry service starting.")
            self._run_collector()

        def _run_collector(self):
            try:
                from altron.telemetry_adapters import EndpointTelemetryWorker
                from run_endpoint_telemetry import build_endpoint_runtime

                program_data = Path(
                    os.environ.get("PROGRAMDATA", r"C:\\ProgramData")
                )
                state_dir = Path(
                    os.environ.get(
                        "ULTRON_STATE_DIR",
                        str(program_data / "ULTRON" / "EndpointTelemetry"),
                    )
                )
                raw_interval = os.environ.get("ULTRON_ENDPOINT_INTERVAL_SECONDS", "30")
                try:
                    interval = int(raw_interval)
                except (TypeError, ValueError, OverflowError):
                    raise ValueError("ULTRON_ENDPOINT_INTERVAL_SECONDS must be an integer.")
                if not 5 <= interval <= 300:
                    raise ValueError("ULTRON endpoint interval must be between 5 and 300 seconds.")

                self.brain, _store, adapter = build_endpoint_runtime(state_dir)
                self.worker = EndpointTelemetryWorker(
                    adapter, interval_seconds=interval
                )
                self.worker.start()
                last_cycles = 0
                last_failures = 0
                while win32event.WaitForSingleObject(self.stop_event, 1000) != win32event.WAIT_OBJECT_0:
                    status = self.worker.status()
                    cycles = int(status.get("cycles", 0))
                    failures = int(status.get("failures", 0))
                    if cycles > last_cycles:
                        last_cycles = cycles
                        servicemanager.LogInfoMsg(
                            "ULTRON endpoint telemetry: "
                            + json.dumps(_safe_service_summary(status), sort_keys=True)
                        )
                    if failures > last_failures:
                        last_failures = failures
                        servicemanager.LogErrorMsg(
                            "ULTRON endpoint telemetry collection degraded: "
                            + json.dumps(_safe_service_summary(status), sort_keys=True)
                        )
            except Exception as exc:
                servicemanager.LogErrorMsg(
                    "ULTRON endpoint telemetry service failed: " + type(exc).__name__
                )
                raise
            finally:
                if self.worker is not None:
                    self.worker.stop(timeout_seconds=10)
                if self.brain is not None:
                    self.brain.close()

    return ULTRONEndpointTelemetryService


def main():
    try:
        servicemanager, win32event, win32service, win32serviceutil = _load_pywin32()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    service_class = build_service_class(
        servicemanager, win32event, win32service, win32serviceutil
    )
    win32serviceutil.HandleCommandLine(service_class)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
