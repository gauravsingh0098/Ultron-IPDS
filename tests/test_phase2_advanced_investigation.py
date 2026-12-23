import json
import tempfile
import unittest
from pathlib import Path

from altron.host_intel import HostTelemetryCollector
from altron.pcap import PcapAnalyzer
from altron.pcap_streams import TcpStreamInspector


class PcapStreamTests(unittest.TestCase):
    def test_out_of_order_tcp_segments_extract_only_safe_http_metadata(self):
        try:
            from scapy.all import Ether, IP, TCP, Raw, wrpcap
        except ImportError:
            self.skipTest("Scapy is not installed")
        request = (
            b"GET /private/path?token=do-not-return HTTP/1.1\r\n"
            b"Host: example.org\r\nAuthorization: Bearer do-not-return\r\n\r\n"
        )
        split = 27
        packets = [
            Ether()/IP(src="198.51.100.10", dst="203.0.113.20")/
            TCP(sport=41000, dport=80, seq=1000 + split, flags="PA")/Raw(load=request[split:]),
            Ether()/IP(src="198.51.100.10", dst="203.0.113.20")/
            TCP(sport=41000, dport=80, seq=1000, flags="PA")/Raw(load=request[:split]),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wrpcap(str(root / "split.pcap"), packets)
            result = PcapAnalyzer(root).analyze("split.pcap")
        metadata = result["application_metadata"]
        self.assertEqual(len(metadata["http_requests"]), 1)
        self.assertEqual(metadata["http_requests"][0]["method"], "GET")
        self.assertEqual(metadata["http_requests"][0]["host"], "example.org")
        encoded = json.dumps(result).lower()
        self.assertNotIn("do-not-return", encoded)
        self.assertNotIn("/private/path", encoded)
        self.assertNotIn("authorization", encoded)
        self.assertFalse(metadata["raw_payloads_exposed"])

    def test_tls_clienthello_extracts_validated_sni_only(self):
        host = b"example.com"
        name = b"\x00" + len(host).to_bytes(2, "big") + host
        names = len(name).to_bytes(2, "big") + name
        extension = b"\x00\x00" + len(names).to_bytes(2, "big") + names
        hello = (
            b"\x03\x03" + (b"\x11" * 32) + b"\x00" +
            b"\x00\x02\x13\x01" + b"\x01\x00" +
            len(extension).to_bytes(2, "big") + extension
        )
        handshake = b"\x01" + len(hello).to_bytes(3, "big") + hello
        record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
        inspector = TcpStreamInspector()
        inspector.add("198.51.100.5", "203.0.113.9", 50000, 443, 10, record)
        result = inspector.summary()
        self.assertEqual(result["tls_client_hellos"][0]["server_name"], "example.com")
        self.assertNotIn(record.hex(), json.dumps(result))

    def test_stream_count_and_byte_limits_are_enforced(self):
        inspector = TcpStreamInspector(max_streams=1, max_bytes_per_stream=1024)
        inspector.add("198.51.100.1", "203.0.113.1", 1, 80, 1, b"A" * 2048)
        inspector.add("198.51.100.2", "203.0.113.2", 2, 80, 1, b"B")
        result = inspector.summary()
        self.assertEqual(result["tcp_streams_seen"], 1)
        self.assertEqual(result["streams_rejected_by_limit"], 1)
        self.assertEqual(result["streams_truncated_by_byte_or_segment_limit"], 1)
        self.assertFalse(result["raw_payloads_exposed"])


class HostProcessDeltaTests(unittest.TestCase):
    def test_process_delta_reports_new_ended_and_status_changed(self):
        collector = HostTelemetryCollector()
        snapshots = iter([
            {"available": True, "truncated": False, "processes": [
                {"pid": 10, "name": "alpha", "status": "running", "created_at": "t1"},
                {"pid": 20, "name": "beta", "status": "sleeping", "created_at": "t2"},
            ]},
            {"available": True, "truncated": False, "processes": [
                {"pid": 10, "name": "alpha", "status": "sleeping", "created_at": "t1"},
                {"pid": 30, "name": "gamma", "status": "running", "created_at": "t3"},
            ]},
        ])
        collector.collect_snapshot = lambda limit=100: next(snapshots)
        baseline = collector.collect_process_delta()
        self.assertEqual(baseline["delta_state"], "baseline")
        result = collector.collect_process_delta()
        self.assertEqual([item["pid"] for item in result["new_processes"]], [30])
        self.assertEqual([item["pid"] for item in result["ended_processes"]], [20])
        self.assertEqual(result["changed_processes"][0]["pid"], 10)
        self.assertNotIn("cmdline", json.dumps(result).lower())
        self.assertNotIn("username", json.dumps(result).lower())

    def test_truncated_snapshot_does_not_create_false_process_exit_claims(self):
        collector = HostTelemetryCollector()
        snapshots = iter([
            {"available": True, "truncated": True, "processes": [
                {"pid": 10, "name": "alpha", "status": "running", "created_at": "t1"},
            ]},
            {"available": True, "truncated": False, "processes": [
                {"pid": 10, "name": "alpha", "status": "running", "created_at": "t1"},
                {"pid": 20, "name": "beta", "status": "running", "created_at": "t2"},
            ]},
        ])
        collector.collect_snapshot = lambda limit=100: next(snapshots)
        self.assertEqual(collector.collect_process_delta()["delta_state"], "incomplete_baseline")
        result = collector.collect_process_delta()
        self.assertEqual(result["delta_state"], "incomplete")
        self.assertEqual(result["ended_processes"], [])
        self.assertEqual(result["new_processes"], [])


if __name__ == "__main__":
    unittest.main()
