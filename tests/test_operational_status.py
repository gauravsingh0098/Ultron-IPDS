import unittest

from altron.operational_status import build_operational_readiness


class OperationalReadinessTests(unittest.TestCase):
    def _snapshot(self, **overrides):
        values = {
            "ultron_enabled": False,
            "automation_level": "assisted",
            "capture_available": True,
            "capture_running": False,
            "geoip_city_available": False,
            "geoip_asn_available": False,
            "endpoint_adapter": {"available": True, "platform": "linux",
                                 "mode": "operator_triggered_read_only"},
            "endpoint_monitoring": {"running": False, "interval_seconds": 30,
                                    "cycles": 0, "failures": 0},
            "incident_store_available": True,
            "evidence_vault_available": True,
            "detection_engineering_available": True,
            "rule_deployment_available": True,
            "rule_deployment": {"deployment_enabled": False},
            "pending_approvals": 0,
            "observed_at": "2026-12-24T00:00:00+00:00",
        }
        values.update(overrides)
        return build_operational_readiness(**values)

    def test_missing_geoip_is_reported_without_fabricated_health_score(self):
        result = self._snapshot()
        self.assertEqual(result["health"], "partial")
        self.assertFalse(result["ultron_enabled"])
        self.assertEqual(result["automation_level"], "assisted")
        self.assertEqual(result["summary"]["unavailable_count"], 2)
        self.assertNotIn("score", result)
        components = {item["id"]: item for item in result["components"]}
        self.assertEqual(components["packet_capture"]["state"], "idle")
        self.assertEqual(components["geoip_city"]["state"], "unavailable")
        self.assertEqual(components["rule_deployment"]["state"], "disabled")

    def test_active_capture_and_endpoint_worker_are_reported_as_active(self):
        result = self._snapshot(
            ultron_enabled=True,
            capture_running=True,
            geoip_city_available=True,
            geoip_asn_available=True,
            endpoint_monitoring={"running": True, "interval_seconds": 30,
                                 "cycles": 4, "failures": 1},
            pending_approvals=2,
        )
        self.assertEqual(result["health"], "active")
        self.assertEqual(result["summary"]["active_count"], 2)
        self.assertEqual(result["summary"]["pending_approvals"], 2)
        components = {item["id"]: item for item in result["components"]}
        self.assertEqual(components["endpoint_polling"]["state"], "active")
        self.assertEqual(components["approval_queue"]["state"], "pending")

    def test_malformed_counts_are_bounded_and_never_negative(self):
        result = self._snapshot(pending_approvals="not-a-number")
        self.assertEqual(result["summary"]["pending_approvals"], 0)

    def test_optional_status_objects_fail_closed(self):
        result = self._snapshot(endpoint_adapter=None, endpoint_monitoring=None,
                                 rule_deployment=None)
        components = {item["id"]: item for item in result["components"]}
        self.assertEqual(components["endpoint_adapter"]["state"], "unavailable")
        self.assertEqual(components["endpoint_polling"]["state"], "idle")
        self.assertEqual(components["rule_deployment"]["state"], "disabled")

    def test_missing_capture_support_is_a_core_degradation(self):
        result = self._snapshot(capture_available=False)
        self.assertEqual(result["health"], "degraded")
        components = {item["id"]: item for item in result["components"]}
        self.assertFalse(components["packet_capture"]["available"])
        self.assertEqual(components["packet_capture"]["state"], "unavailable")

if __name__ == "__main__":
    unittest.main()
