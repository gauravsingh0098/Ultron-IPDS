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


if __name__ == "__main__":
    unittest.main()
