import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

from altron.telemetry_adapters import EndpointTelemetryAdapter, EndpointTelemetryWorker


class FakeEndpointIntelligence:
    def scan_processes(self, limit):
        return {
            "snapshot": {"available": True, "collected_at": "2026-12-24T10:00:00Z"},
            "process_history": {"state": "compared"},
            "process_observations": [{
                "event_id": "process-a",
                "process_name": "powershell.exe",
                "parent_process": "winword.exe",
                "created_at": "2026-12-24T09:59:00Z",
            }],
        }

    def network_snapshot(self, limit):
        return {
            "available": True, "collected_at": "2026-12-24T10:00:00Z",
            "total_connections": 1, "truncated": False,
            "connections": [{
                "local_address": "192.0.2.10", "local_port": 50000,
                "remote_address": "203.0.113.10", "remote_port": 443,
                "type": "tcp", "status": "ESTABLISHED", "pid": 123,
            }],
        }


class FakeAuthLog:
    def collect(self, host_id=None):
        return {"available": False, "events": [], "lines_read": 0,
                "reason": "test source disabled"}


class FakeBrain:
    def __init__(self):
        self.events = []

    def analyze_telemetry_event(self, event):
        self.events.append(event)
        findings = []
        if event["event_type"] == "process":
            findings.append({
                "finding_id": "finding-process",
                "rule_id": "ULTRON.PROCESS.OFFICE_SPAWNED_SCRIPT",
                "severity": "HIGH", "confidence": 76,
                "event_ids": [event["event_id"]],
            })
        return {
            "accepted": True, "findings": findings,
            "linked_incidents": [{"incident_id": "incident-1"}] if findings else [],
        }


class EndpointTelemetryAdapterTests(unittest.TestCase):
    def test_collect_connects_existing_process_and_socket_inventory_to_detection(self):
        brain = FakeBrain()
        adapter = EndpointTelemetryAdapter(
            FakeEndpointIntelligence(), brain,
            host_name=lambda: "private-hostname",
            platform_name=lambda: "Linux", auth_log=FakeAuthLog(),
        )
        result = adapter.collect()
        self.assertEqual(result["status"], "collected")
        self.assertEqual(result["process_scan"]["events_analyzed"], 1)
        self.assertEqual(result["network_scan"]["events_analyzed"], 1)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(len(result["linked_incidents"]), 1)
        self.assertEqual([event["event_type"] for event in brain.events],
                         ["process", "network"])
        self.assertEqual(brain.events[0]["source"], "linux_endpoint")
        self.assertEqual(brain.events[1]["source_type"], "endpoint")
        self.assertNotIn("command_line", str(brain.events))
        self.assertNotIn("executable_path", str(brain.events))
        self.assertNotIn("private-hostname", str(result))

    def test_partial_source_failure_does_not_hide_healthy_network_telemetry(self):
        class PartiallyFailingEndpoint:
            def scan_processes(self, limit):
                raise PermissionError("private path and host details")

            def network_snapshot(self, limit):
                return {
                    "available": True, "collected_at": "2026-12-24T10:00:00Z",
                    "total_connections": 1, "truncated": False,
                    "connections": [{
                        "local_address": "192.0.2.10", "local_port": 50000,
                        "remote_address": "203.0.113.10", "remote_port": 443,
                        "type": "tcp", "status": "ESTABLISHED", "pid": 123,
                    }],
                }

        class FakeAuditLog:
            def collect(self, host_id=None):
                return {"available": False, "events": [], "records_read": 0,
                        "reason": "test source unavailable"}

        adapter = EndpointTelemetryAdapter(
            PartiallyFailingEndpoint(), FakeBrain(),
            host_name=lambda: "private-hostname",
            platform_name=lambda: "Linux",
            auth_log=FakeAuthLog(),
            audit_log=FakeAuditLog(),
        )
        result = adapter.collect()
        self.assertEqual(result["status"], "collected")
        self.assertEqual(result["source_health"]["endpoint_process"]["state"], "unavailable")
        self.assertEqual(result["source_health"]["endpoint_network"]["state"], "healthy")
        self.assertEqual(result["network_scan"]["events_analyzed"], 1)
        self.assertEqual(result["errors"][0]["reason"], "PermissionError")
        self.assertNotIn("private path and host details", str(result))
        self.assertNotIn("private-hostname", str(result))

    def test_windows_security_events_are_forwarded_to_shared_detection(self):
        class FakeWindowsAuthLog:
            def collect(self, host_id=None):
                return {
                    "available": True, "records_read": 2, "events_parsed": 2,
                    "events_skipped": 0,
                    "channels": {"Security": "available", "System": "available"},
                    "events": [
                        {
                            "event_id": "winevent-test",
                            "event_type": "authentication",
                            "observed_at": "2026-12-24T10:00:00+00:00",
                            "host_id": "host-pseudonym",
                            "source": "windows_security_log",
                            "source_type": "identity",
                            "parse_quality": 90,
                            "identity_ref": "identity-pseudonym",
                            "source_ip": "203.0.113.9",
                            "outcome": "failure",
                            "remote": True,
                            "action": "login",
                        },
                        {
                            "event_id": "windows-system-service",
                            "event_type": "process",
                            "observed_at": "2026-12-24T10:00:01+00:00",
                            "host_id": "host-pseudonym",
                            "source": "windows_system_log",
                            "source_type": "endpoint",
                            "parse_quality": 90,
                            "process_name": "service",
                            "parent_process": "",
                            "action": "service_created",
                        },
                    ],
                }

        brain = FakeBrain()
        adapter = EndpointTelemetryAdapter(
            FakeEndpointIntelligence(), brain,
            host_name=lambda: "private-hostname",
            platform_name=lambda: "Windows",
            auth_log=FakeAuthLog(),
            windows_auth_log=FakeWindowsAuthLog(),
        )
        result = adapter.collect()
        auth_events = [event for event in brain.events
                       if event["event_type"] == "authentication"]
        self.assertEqual(len(auth_events), 1)
        self.assertEqual(auth_events[0]["source"], "windows_security_log")
        process_events = [event for event in brain.events if event["event_type"] == "process" and event["source"] == "windows_system_log"]
        self.assertEqual(len(process_events), 1)
        self.assertEqual(process_events[0]["source"], "windows_system_log")
        self.assertEqual(process_events[0]["action"], "service_created")
        self.assertEqual(result["authentication_scan"]["events_analyzed"], 1)
        self.assertEqual(result["authentication_scan"]["process_events_analyzed"], 1)
        self.assertEqual(result["authentication_scan"]["channels"]["System"], "available")
        self.assertEqual(result["authority"], "advisory_only")

    def test_ipds_alert_bridge_forwards_only_network_metadata(self):
        brain = FakeBrain()
        adapter = EndpointTelemetryAdapter(
            FakeEndpointIntelligence(), brain,
            host_name=lambda: "private-hostname",
            platform_name=lambda: "Linux",
            auth_log=FakeAuthLog(),
        )
        adapter.analyze_ipds_alert({
            "src": "198.51.100.4", "dst": "192.0.2.10",
            "sport": 54000, "dport": 22, "proto": "TCP",
            "payload": "sensitive-packet-data",
        }, {"sid": "3000001", "msg": "ignored raw alert message"})
        event = brain.events[0]
        self.assertEqual(event["source"], "ipds_network")
        self.assertEqual(event["source_type"], "network")
        self.assertEqual(event["destination_port"], 22)
        self.assertNotIn("payload", event)
        self.assertNotIn("bytes_out", event)
        self.assertNotIn("sensitive-packet-data", str(event))

    def test_status_discloses_manual_read_only_collection(self):
        adapter = EndpointTelemetryAdapter(
            FakeEndpointIntelligence(), FakeBrain(),
            host_name=lambda: "host", platform_name=lambda: "Windows",
            auth_log=FakeAuthLog(),
        )
        status = adapter.status()
        self.assertEqual(status["mode"], "operator_triggered_read_only")
        self.assertFalse(status["response_authority"])


class EndpointTelemetryWorkerTests(unittest.TestCase):
    def test_worker_is_opt_in_idempotent_and_stops_cleanly(self):
        called = threading.Event()

        class FakeAdapter:
            def collect(self):
                called.set()
                return {
                    "status": "collected",
                    "platform": "Linux",
                    "findings": [{"finding_id": "f1"}],
                    "linked_incidents": [],
                    "errors": [],
                    "source_health": {
                        "endpoint_process": {"state": "healthy", "events_analyzed": 2},
                    },
                    "authority": "advisory_only",
                }

        worker = EndpointTelemetryWorker(FakeAdapter(), interval_seconds=5)
        self.assertFalse(worker.status()["running"])
        started = worker.start()
        self.assertTrue(started["running"])
        self.assertTrue(called.wait(2))
        again = worker.start()
        self.assertTrue(again["running"])
        stopped = worker.stop(timeout_seconds=2)
        self.assertFalse(stopped["running"])
        self.assertEqual(stopped["cycles"], 1)
        self.assertEqual(stopped["last_summary"]["findings"], 1)
        self.assertEqual(
            stopped["last_summary"]["source_health"]["endpoint_process"]["state"],
            "healthy",
        )
        self.assertFalse(stopped["response_authority"])
        self.assertFalse(stopped["kernel_sensor"])
        self.assertFalse(stopped["os_service"])

    def test_worker_marks_running_collector_degraded_when_all_sources_unavailable(self):
        called = threading.Event()

        class UnavailableAdapter:
            def collect(self):
                called.set()
                return {
                    "status": "collected", "platform": "Linux",
                    "findings": [], "linked_incidents": [], "errors": [],
                    "source_health": {
                        "endpoint_process": {"state": "unavailable", "events_analyzed": 0},
                        "endpoint_network": {"state": "unavailable", "events_analyzed": 0},
                        "authentication": {"state": "unavailable", "events_analyzed": 0},
                        "linux_audit": {"state": "unavailable", "events_analyzed": 0},
                    },
                    "authority": "advisory_only",
                }

        worker = EndpointTelemetryWorker(UnavailableAdapter(), interval_seconds=5)
        worker.start()
        self.assertTrue(called.wait(2))
        deadline = time.monotonic() + 2
        while worker.status()["cycles"] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        status = worker.status()
        self.assertTrue(status["running"])
        self.assertEqual(status["health_state"], "degraded")
        worker.stop(timeout_seconds=2)

    def test_worker_reports_freshness_and_marks_success_stale(self):
        called = threading.Event()
        now = [datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)]

        class SuccessfulAdapter:
            def collect(self):
                called.set()
                return {
                    "status": "collected", "platform": "Linux",
                    "findings": [], "linked_incidents": [], "errors": [],
                    "authority": "advisory_only",
                }

        worker = EndpointTelemetryWorker(
            SuccessfulAdapter(), interval_seconds=5, clock=lambda: now[0]
        )
        self.assertEqual(worker.status()["health_state"], "disabled")
        worker.start()
        self.assertTrue(called.wait(2))
        deadline = time.monotonic() + 2
        while worker.status()["cycles"] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        healthy = worker.status()
        self.assertEqual(healthy["health_state"], "healthy")
        self.assertEqual(healthy["last_success_at"], "2026-12-26T12:00:00+00:00")
        self.assertEqual(healthy["last_success_age_seconds"], 0)
        self.assertEqual(healthy["freshness_limit_seconds"], 35)

        now[0] += timedelta(seconds=36)
        stale = worker.status()
        self.assertEqual(stale["health_state"], "stale")
        self.assertEqual(stale["last_success_age_seconds"], 36)
        worker.stop(timeout_seconds=2)

    def test_worker_marks_repeated_collection_errors_degraded(self):
        called = threading.Event()

        class FailingAdapter:
            def collect(self):
                called.set()
                raise RuntimeError("private telemetry detail")

        worker = EndpointTelemetryWorker(
            FailingAdapter(), interval_seconds=5,
            clock=lambda: datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
        )
        worker.start()
        self.assertTrue(called.wait(2))
        deadline = time.monotonic() + 2
        while worker.status()["failures"] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        status = worker.status()
        self.assertEqual(status["health_state"], "degraded")
        self.assertEqual(status["consecutive_failures"], 1)
        self.assertEqual(status["last_error_type"], "RuntimeError")
        self.assertNotIn("private telemetry detail", str(status))
        worker.stop(timeout_seconds=2)

    def test_worker_reports_failures_without_exposing_exception_details(self):
        called = threading.Event()

        class FailingAdapter:
            def collect(self):
                called.set()
                raise RuntimeError("private telemetry detail")

        worker = EndpointTelemetryWorker(FailingAdapter(), interval_seconds=5)
        worker.start()
        self.assertTrue(called.wait(2))
        status = worker.stop(timeout_seconds=2)
        self.assertEqual(status["failures"], 1)
        self.assertEqual(status["health_state"], "stopped")
        self.assertNotIn("private telemetry detail", str(status))

    def test_worker_rejects_unsafe_poll_intervals(self):
        for value in (True, 4, 301, "30"):
            with self.assertRaises(ValueError):
                EndpointTelemetryWorker(FakeBrain(), interval_seconds=value)



if __name__ == "__main__":
    unittest.main()
