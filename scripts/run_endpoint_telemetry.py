"""Standalone read-only endpoint telemetry service runtime.

This runner is intentionally separate from the PyQt desktop process. It uses
bounded process/socket snapshots and existing read-only host log adapters.
It has no firewall, shell, network-client, rule-deployment or response tools.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import stat
import sys
import threading
from pathlib import Path


def _prepare_state_dir(raw_path: str | Path) -> Path:
    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    # Refuse symlinks in the state directory path. A service must not write
    # databases through an operator-controlled symlink.
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError("State directory path must not contain symlinks.")
        if current.exists() and not current.is_dir():
            raise ValueError("State directory path components must be directories.")
    absolute.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not absolute.is_dir():
        raise ValueError("State directory must be a directory.")
    if os.name == "posix":
        os.chmod(absolute, 0o700)
    return absolute


def build_endpoint_runtime(state_dir: str | Path):
    """Build the same detection path used by the desktop app without Qt."""
    state = _prepare_state_dir(state_dir)
    # Import after the script has established the repository's src path.
    from altron.brain import AltronBrain, AltronPolicy
    from altron.endpoint_intel import EndpointEventStore, EndpointIntelligence
    from altron.host_intel import HostTelemetryCollector
    from altron.telemetry_adapters import EndpointTelemetryAdapter

    policy = AltronPolicy(str(state / "altron_policy.json"))
    brain = AltronBrain(
        policy,
        audit_path=str(state / "altron_audit.jsonl"),
        incident_db_path=str(state / "ultron_incidents.sqlite3"),
    )
    endpoint_store = EndpointEventStore(str(state / "ultron_endpoint.sqlite3"))
    endpoint_intel = EndpointIntelligence(
        HostTelemetryCollector(), endpoint_store
    )
    adapter = EndpointTelemetryAdapter(endpoint_intel, brain)
    return brain, endpoint_store, adapter


def _safe_count(value) -> int:
    return len(value) if isinstance(value, (list, tuple, dict)) else 0


def _safe_nonnegative_int(value) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return max(0, min(int(value), 1_000_000_000))
    except (TypeError, ValueError, OverflowError):
        return 0


def safe_summary(result: dict) -> dict:
    """Return operational counters only; never print event details or identities."""
    result = result if isinstance(result, dict) else {}
    scans = {}
    for name in ("process_scan", "authentication_scan", "audit_scan", "network_scan"):
        value = result.get(name)
        if isinstance(value, dict):
            scans[name] = {
                key: value.get(key)
                for key in (
                    "available", "state", "observations", "events_analyzed",
                    "events_parsed", "records_read", "connections_observed",
                    "truncated",
                )
                if key in value
            }
    return {
        "status": str(result.get("status", "unknown"))[:32],
        "platform": str(result.get("platform", "unknown"))[:24],
        "findings": _safe_count(result.get("findings", [])),
        "linked_incidents": _safe_count(result.get("linked_incidents", [])),
        "errors": _safe_count(result.get("errors", [])),
        "scans": scans,
        "source_health": {
            str(name)[:48]: {
                "state": str(value.get("state", "unknown"))[:24],
                "events_analyzed": _safe_nonnegative_int(value.get("events_analyzed", 0)),
            }
            for name, value in (
                result.get("source_health", {}).items()
                if isinstance(result.get("source_health"), dict) else []
            )
            if isinstance(value, dict)
        },
        "authority": "advisory_only",
        "response_actions_performed": False,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run ULTRON's read-only endpoint telemetry collector."
    )
    parser.add_argument(
        "--state-dir", default=os.environ.get("ULTRON_STATE_DIR", "logs/endpoint-service"),
        help="Private writable state directory (default: logs/endpoint-service).",
    )
    parser.add_argument("--interval", type=int, default=30,
                        help="Polling interval in seconds (5–300; default: 30).")
    parser.add_argument("--once", action="store_true",
                        help="Collect one snapshot and print counters only.")
    args = parser.parse_args(argv)

    repository_root = Path(__file__).resolve().parents[1]
    source_root = repository_root / "src"
    if str(source_root) not in sys.path:
        sys.path.insert(0, str(source_root))

    if not 5 <= args.interval <= 300:
        parser.error("--interval must be between 5 and 300 seconds.")

    stop_event = threading.Event()
    if not args.once:
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, lambda _signum, _frame: stop_event.set())

    brain = None
    try:
        brain, _store, adapter = build_endpoint_runtime(args.state_dir)
        if args.once:
            print(json.dumps(safe_summary(adapter.collect()), sort_keys=True))
            return 0
        return 0 if _run_with_existing_runtime(adapter, args.interval, stop_event) else 1
    except Exception as exc:
        print(f"ULTRON endpoint service could not start: {type(exc).__name__}", file=sys.stderr)
        return 2
    finally:
        if brain is not None:
            brain.close()


def _run_with_existing_runtime(adapter, interval_seconds, stop_event):
    from altron.telemetry_adapters import EndpointTelemetryWorker
    worker = EndpointTelemetryWorker(adapter, interval_seconds=interval_seconds)
    last_cycles = 0
    last_failures = 0
    worker.start()
    try:
        while not stop_event.wait(0.5):
            status = worker.status()
            if status["cycles"] > last_cycles:
                last_cycles = status["cycles"]
                print(json.dumps({
                    "service": "ultron_endpoint_telemetry",
                    "event": "collection_completed",
                    "cycle": last_cycles,
                    "last_run_at": status["last_run_at"],
                    "summary": status["last_summary"],
                    "response_actions_performed": False,
                }, sort_keys=True), flush=True)
            if status["failures"] > last_failures:
                last_failures = status["failures"]
                print(json.dumps({
                    "service": "ultron_endpoint_telemetry",
                    "event": "collection_failed",
                    "failures": last_failures,
                    "response_actions_performed": False,
                }, sort_keys=True), flush=True)
        status = worker.stop(timeout_seconds=10)
        return not status.get("stop_timed_out", False)
    finally:
        if worker.status().get("running"):
            worker.stop(timeout_seconds=10)


if __name__ == "__main__":
    raise SystemExit(main())
