import unittest
from datetime import datetime, timedelta, timezone

from src.altron.simulation_planner import LabSimulationPlanner


class LabSimulationPlannerTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.clock_value = [self.now]
        self.planner = LabSimulationPlanner(clock=lambda: self.clock_value[0])
        self.scope = self.planner.create_scope(
            scope_id="LAB-001",
            targets=["192.168.56.10", "ultron-lab.test"],
            authorization_reference="TICKET-123",
            authorized_by="analyst1",
            expires_at=self.now + timedelta(days=2),
            max_tests=5,
        )

    def test_creates_private_lab_plan_with_mitre_and_regression_gates(self):
        plan = self.planner.create_plan(
            self.scope,
            target="192.168.56.10",
            scenario_ids=["password_spray_positive"],
            scheduled_at=self.now + timedelta(minutes=2),
            duration_minutes=10,
        )
        self.assertEqual(plan["suite_id"], "ultron-behaviour-regression-v3")
        self.assertEqual(plan["execution_mode"], "offline_fixture_only")
        self.assertFalse(plan["execution_supported"])
        self.assertFalse(plan["live_target_contacted"])
        self.assertIn("ULTRON.IDENTITY.PASSWORD_SPRAY", plan["expected_rule_ids"])
        mapping = plan["mitre_coverage"]["ULTRON.IDENTITY.PASSWORD_SPRAY"]
        self.assertEqual(mapping["mapping_status"], "analyst_reviewed")
        with self.assertRaisesRegex(ValueError, "scheduled time"):
            self.planner.run_offline_regression_gate(plan)
        self.clock_value[0] += timedelta(minutes=2)
        report = self.planner.run_offline_regression_gate(plan)
        self.assertTrue(report["passed"])
        self.assertEqual(report["scenario_count"], 24)
        self.assertFalse(report["live_target_contacted"])
        self.assertFalse(report["network_actions_performed"])

    def test_rejects_public_and_link_local_targets(self):
        for target in ("8.8.8.8", "169.254.1.10", "2001:4860:4860::8888", "example.com"):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    self.planner.create_scope(
                        scope_id="LAB-002",
                        targets=[target],
                        authorization_reference="TICKET-124",
                        authorized_by="analyst1",
                        expires_at=self.now + timedelta(days=1),
                    )

    def test_accepts_loopback_rfc1918_ula_and_test_hostnames(self):
        scope = self.planner.create_scope(
            scope_id="LAB-003",
            targets=["127.0.0.1", "10.10.10.10", "172.20.1.1", "192.168.1.1",
                     "fd00::10", "localhost", "sensor.ultron.test"],
            authorization_reference="TICKET-125",
            authorized_by="analyst1",
            expires_at=self.now + timedelta(days=1),
        )
        self.assertEqual(len(scope["targets"]), 7)

    def test_scope_and_plan_are_immutable_capabilities(self):
        altered = dict(self.scope)
        altered["targets"] = ["8.8.8.8"]
        with self.assertRaisesRegex(ValueError, "issued by this planner"):
            self.planner.create_plan(
                altered, target="8.8.8.8", scenario_ids=["password_spray_positive"],
                scheduled_at=self.now + timedelta(minutes=2),
            )
        plan = self.planner.create_plan(
            self.scope, target="192.168.56.10",
            scenario_ids=["password_spray_positive"],
            scheduled_at=self.now + timedelta(minutes=2),
        )
        altered_plan = dict(plan)
        altered_plan["target_ref"] = "8.8.8.8"
        self.clock_value[0] += timedelta(minutes=2)
        with self.assertRaisesRegex(ValueError, "must not be modified"):
            self.planner.run_offline_regression_gate(altered_plan)

    def test_rejects_expired_scope_and_schedule_outside_authorization_window(self):
        with self.assertRaisesRegex(ValueError, "finish before"):
            self.planner.create_plan(
                self.scope, target="192.168.56.10",
                scenario_ids=["password_spray_positive"],
                scheduled_at=self.now + timedelta(days=2) - timedelta(minutes=5),
                duration_minutes=10,
            )
        self.clock_value[0] += timedelta(days=3)
        with self.assertRaisesRegex(ValueError, "expired"):
            self.planner.create_plan(
                self.scope, target="192.168.56.10",
                scenario_ids=["password_spray_positive"],
                scheduled_at=self.clock_value[0] + timedelta(minutes=2),
            )


    def test_revoking_scope_invalidates_its_scheduled_plans(self):
        plan = self.planner.create_plan(
            self.scope, target="192.168.56.10",
            scenario_ids=["password_spray_positive"],
            scheduled_at=self.now + timedelta(minutes=2),
        )
        self.assertTrue(self.planner.revoke_scope("LAB-001"))
        self.clock_value[0] += timedelta(minutes=2)
        with self.assertRaisesRegex(ValueError, "revoked"):
            self.planner.run_offline_regression_gate(plan)

    def test_rejects_unknown_duplicate_or_excess_scenarios(self):
        with self.assertRaisesRegex(ValueError, "unknown"):
            self.planner.create_plan(
                self.scope, target="192.168.56.10",
                scenario_ids=["unknown_scenario"],
                scheduled_at=self.now + timedelta(minutes=2),
            )
        with self.assertRaisesRegex(ValueError, "unique"):
            self.planner.create_plan(
                self.scope, target="192.168.56.10",
                scenario_ids=["password_spray_positive", "password_spray_positive"],
                scheduled_at=self.now + timedelta(minutes=2),
            )
        with self.assertRaisesRegex(ValueError, "test limit"):
            self.planner.create_plan(
                self.scope, target="192.168.56.10",
                scenario_ids=[
                    "password_spray_positive", "password_spray_negative",
                    "lateral_positive", "lateral_negative", "ransomware_positive",
                    "ransomware_negative",
                ],
                scheduled_at=self.now + timedelta(minutes=2),
            )


if __name__ == "__main__":
    unittest.main()
