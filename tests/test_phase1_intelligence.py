import json
import tempfile
import unittest
from pathlib import Path

from altron.host_intel import HostTelemetryCollector
from altron.pcap import PcapAnalyzer
from altron.threat_intel_providers import VirusTotalProvider


class _FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, limit):
        return self.payload[:limit]


class PcapAnalyzerTests(unittest.TestCase):
    def setUp(self):
        try:
            from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap
        except ImportError:
            self.skipTest("Scapy is not installed")
        self.scapy = (Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap)

    def test_metadata_only_pcap_analysis(self):
        Ether, IP, TCP, UDP, DNS, DNSQR, Raw, wrpcap = self.scapy
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / "sample.pcap"
            packets = [
                Ether()/IP(src="198.51.100.10", dst="203.0.113.20")/TCP(sport=40000, dport=443, flags="S"),
                Ether()/IP(src="198.51.100.10", dst="203.0.113.20")/UDP(sport=53000, dport=53)/DNS(qd=DNSQR(qname="example.com")),
                Ether()/IP(src="198.51.100.10", dst="203.0.113.20")/TCP(sport=40001, dport=80, flags="PA")/Raw(load=b"GET /secret?token=do-not-store HTTP/1.1\\r\\nHost: example.org\\r\\n\\r\\n"),
            ]
            wrpcap(str(capture), packets)
            result = PcapAnalyzer(root).analyze("sample.pcap")
            self.assertEqual(result["packet_count"], 3)
            self.assertEqual(result["protocol_counts"]["tcp"], 2)
            self.assertEqual(result["protocol_counts"]["udp"], 1)
            self.assertEqual(result["dns_queries"], ["example.com"])
            self.assertEqual(result["tcp_flags"]["syn"], 1)
            self.assertFalse(result["raw_payloads_exposed"])
            self.assertNotIn("do-not-store", json.dumps(result))
            self.assertEqual(len(result["sha256"]), 64)

    def test_capture_path_and_extension_are_confined(self):
        _Ether, _IP, _TCP, _UDP, _DNS, _DNSQR, _Raw, wrpcap = self.scapy
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "evidence"
            root.mkdir()
            outside = Path(directory) / "outside.pcap"
            wrpcap(str(outside), [])
            analyzer = PcapAnalyzer(root)
            with self.assertRaises(ValueError):
                analyzer.analyze(outside)
            text_file = root / "capture.txt"
            text_file.write_text("not a capture", encoding="utf-8")
            with self.assertRaises(ValueError):
                analyzer.analyze("capture.txt")

    def test_packet_limit_is_reported_as_truncated(self):
        _Ether, IP, _TCP, _UDP, _DNS, _DNSQR, _Raw, wrpcap = self.scapy
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wrpcap(str(root / "many.pcap"), [IP(src="198.51.100.1", dst="203.0.113.1") for _ in range(4)])
            result = PcapAnalyzer(root, max_packets=2).analyze("many.pcap")
            self.assertEqual(result["packet_count"], 2)
            self.assertTrue(result["truncated"])


class HostTelemetryTests(unittest.TestCase):
    def test_snapshot_is_bounded_and_does_not_collect_command_lines(self):
        result = HostTelemetryCollector().collect_snapshot(limit=5)
        self.assertIn("available", result)
        self.assertTrue(result["analysis_only"])
        if result["available"]:
            self.assertLessEqual(result["returned_processes"], 5)
            self.assertNotIn('"cmdline"', json.dumps(result).lower())
            self.assertNotIn('"username"', json.dumps(result).lower())


class VirusTotalProviderTests(unittest.TestCase):
    def test_live_lookup_uses_fixed_provider_and_returns_bounded_verdict(self):
        payload = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 8},
            "reputation": -4,
        }}}
        seen = {}

        def opener(request, timeout):
            seen["url"] = request.full_url
            seen["key"] = request.get_header("X-apikey")
            seen["timeout"] = timeout
            return _FakeResponse(payload)

        provider = VirusTotalProvider(api_key="test-key", opener=opener)
        result = provider.lookup("8.8.8.8")
        self.assertEqual(result["reputation"], "malicious")
        self.assertEqual(result["analysis_stats"]["malicious"], 2)
        self.assertEqual(seen["key"], "test-key")
        self.assertIn("/ip_addresses/8.8.8.8", seen["url"])
        self.assertLessEqual(seen["timeout"], 20)

    def test_successful_results_are_cached(self):
        calls = []
        payload = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 3}
        }}}

        def opener(_request, timeout):
            calls.append(timeout)
            return _FakeResponse(payload)

        provider = VirusTotalProvider(api_key="test-key", opener=opener)
        first = provider.lookup("8.8.4.4")
        second = provider.lookup("8.8.4.4")
        self.assertEqual(first["reputation"], "no_malicious_detections")
        self.assertEqual(second["cache"], "hit")
        self.assertEqual(len(calls), 1)

    def test_private_addresses_and_missing_credentials_are_rejected(self):
        provider = VirusTotalProvider(api_key="test-key")
        with self.assertRaises(ValueError):
            provider.lookup("192.168.1.10")
        with self.assertRaises(RuntimeError):
            VirusTotalProvider(api_key="").lookup("8.8.8.8")

    def test_url_lookup_normalizes_and_hides_query_from_output(self):
        payload = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 1}
        }}}
        provider = VirusTotalProvider(api_key="test-key", opener=lambda *_a, **_k: _FakeResponse(payload))
        result = provider.lookup("https://example.com/path?token=private-value#fragment")
        self.assertEqual(result["kind"], "url")
        self.assertNotIn("private-value", json.dumps(result))
        self.assertNotIn("fragment", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
