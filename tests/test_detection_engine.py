import unittest

from detection.signatures_improved import DetectionEngine


class DetectionEngineRegressionTests(unittest.TestCase):
    @staticmethod
    def packet(payload, dport=80, src="198.51.100.25"):
        return {
            "src": src,
            "dst": "203.0.113.10",
            "proto": "TCP",
            "sport": 51000,
            "dport": dport,
            "payload": payload,
        }

    def test_boolean_sqli_requires_web_context_and_attack_context(self):
        engine = DetectionEngine()
        alerts = engine.process(self.packet("' OR 1=1 -- "))
        self.assertIn("3000001", {item["sid"] for item in alerts})

    def test_plain_select_keyword_is_not_enough_for_sqli_alert(self):
        engine = DetectionEngine()
        alerts = engine.process(self.packet("SELECT * FROM users"))
        self.assertNotIn("3000001", {item["sid"] for item in alerts})
        self.assertNotIn("3000002", {item["sid"] for item in alerts})

    def test_script_tag_signature_requires_web_port(self):
        engine = DetectionEngine()
        payload = "<script>alert(1)</script>"
        web_alerts = engine.process(self.packet(payload, dport=80, src="198.51.100.26"))
        non_web_alerts = engine.process(self.packet(payload, dport=22, src="198.51.100.27"))
        self.assertIn("3000010", {item["sid"] for item in web_alerts})
        self.assertNotIn("3000010", {item["sid"] for item in non_web_alerts})

    def test_same_signature_is_deduplicated_per_source(self):
        engine = DetectionEngine()
        first = engine.process(self.packet("' OR 1=1 -- ", src="198.51.100.28"))
        second = engine.process(self.packet("' OR 1=1 -- ", src="198.51.100.28"))
        self.assertIn("3000001", {item["sid"] for item in first})
        self.assertNotIn("3000001", {item["sid"] for item in second})

    def test_malformed_packet_metadata_is_ignored_safely(self):
        engine = DetectionEngine()
        self.assertEqual(engine.process(None), [])
        self.assertEqual(engine.process({"src": 123, "payload": "x"}), [])
        self.assertEqual(engine.process(self.packet("x", dport="invalid")), [])
        self.assertEqual(engine.process(self.packet(None)), [])
        self.assertEqual(engine.process(self.packet(["not", "text"])), [])
        self.assertEqual(engine.process(self.packet("x", dport=70000)), [])

    def test_bytes_payload_is_decoded_for_detection(self):
        engine = DetectionEngine()
        packet = self.packet(b"<script>alert(1)</script>", src="198.51.100.31")
        alerts = engine.process(packet)
        self.assertIn("3000010", {item["sid"] for item in alerts})
        self.assertIsInstance(packet["payload"], bytes)

    def test_inspection_payload_is_bounded(self):
        engine = DetectionEngine()
        payload = ("A" * (engine.MAX_INSPECT_PAYLOAD_CHARS + 1)) + "<script>alert(1)</script>"
        alerts = engine.process(self.packet(payload, src="198.51.100.32"))
        self.assertNotIn("3000010", {item["sid"] for item in alerts})

    def test_union_select_signature_and_non_sql_text(self):
        engine = DetectionEngine()
        attack = engine.process(self.packet(
            "UNION SELECT username,password FROM users",
            src="198.51.100.33",
        ))
        benign = engine.process(self.packet(
            "The phrase UNION SELECT appears in this documentation.",
            src="198.51.100.34",
            dport=22,
        ))
        self.assertIn("3000002", {item["sid"] for item in attack})
        self.assertNotIn("3000002", {item["sid"] for item in benign})

    def test_command_injection_requires_web_port(self):
        engine = DetectionEngine()
        payload = "GET /?x=1; id HTTP/1.1"
        web = engine.process(self.packet(payload, dport=80, src="198.51.100.35"))
        ssh = engine.process(self.packet(payload, dport=22, src="198.51.100.36"))
        self.assertIn("3000020", {item["sid"] for item in web})
        self.assertNotIn("3000020", {item["sid"] for item in ssh})

    def test_directory_traversal_sensitive_file_signature(self):
        engine = DetectionEngine()
        alerts = engine.process(self.packet(
            "GET /../../etc/passwd HTTP/1.1",
            src="198.51.100.37",
        ))
        self.assertIn("3000031", {item["sid"] for item in alerts})

    def test_port_scan_requires_unique_ports_inside_window(self):
        engine = DetectionEngine()
        profile = engine._profile("198.51.100.38")
        rule = next(item for item in __import__(
            "detection.signatures_improved", fromlist=["THRESHOLD_SIGS"]
        ).THRESHOLD_SIGS if item["sid"] == "4000010")
        for port in range(1000, 1019):
            self.assertFalse(engine._threshold(
                rule, {"src": profile.ip, "dport": port}, profile, 1000.0
            ))
        self.assertTrue(engine._threshold(
            rule, {"src": profile.ip, "dport": 1019}, profile, 1000.0
        ))

    def test_port_scan_discards_ports_outside_window(self):
        engine = DetectionEngine()
        profile = engine._profile("198.51.100.39")
        from detection.signatures_improved import THRESHOLD_SIGS
        rule = next(item for item in THRESHOLD_SIGS if item["sid"] == "4000010")
        for port in range(1000, 1019):
            self.assertFalse(engine._threshold(
                rule, {"src": profile.ip, "dport": port}, profile, 1000.0
            ))
        self.assertFalse(engine._threshold(
            rule, {"src": profile.ip, "dport": 1019}, profile, 1011.0
        ))
        self.assertEqual(profile.port_set, {1019})


if __name__ == "__main__":
    unittest.main()
