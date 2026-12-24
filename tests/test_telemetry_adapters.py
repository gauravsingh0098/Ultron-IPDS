import unittest

from altron.telemetry_adapters import EndpointTelemetryAdapter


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

    def test_windows_security_events_are_forwarded_to_shared_detection(self):
        class FakeWindowsAuthLog:
            def collect(self, host_id=None):
                return {
                    "available": True, "records_read": 1, "events_parsed": 1,
                    "events_skipped": 0,
                    "events": [{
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
                    }],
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
        self.assertEqual(result["authentication_scan"]["events_analyzed"], 1)
        self.assertFalse(result.get("response_authority", True))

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


if __name__ == "__main__":
    unittest.main()
