import unittest

from altron.detection_regression import (
    COVERAGE,
    SUITE_ID,
    build_standard_regression_scenarios,
    run_standard_regression_suite,
)


class DetectionRegressionSuiteTests(unittest.TestCase):
    def test_suite_has_positive_and_negative_scenario_for_each_rule(self):
        scenarios = build_standard_regression_scenarios()
        self.assertEqual(len(scenarios), 24)
        by_name = {item["name"]: item for item in scenarios}
        names = set(by_name)
        self.assertEqual(len(names), 24)
        for rule_id in COVERAGE:
            positives = [
                scenario for scenario in scenarios
                if rule_id in scenario["expected_rules"]
            ]
            negatives = [
                scenario for scenario in scenarios
                if rule_id not in scenario["expected_rules"]
                and scenario["name"].endswith("_negative")
                and scenario["name"].replace("_negative", "_positive") in names
                and rule_id in by_name[
                    scenario["name"].replace("_negative", "_positive")
                ]["expected_rules"]
            ]
            self.assertEqual(len(positives), 1, rule_id)
            self.assertEqual(len(negatives), 1, rule_id)

    def test_standard_regression_metrics_are_clean_for_synthetic_pack(self):
        report = run_standard_regression_suite()
        self.assertEqual(report["suite_id"], SUITE_ID)
        self.assertEqual(report["scope"], "labelled_fixture_scenarios_only")
        self.assertEqual(report["scenario_count"], 24)
        self.assertFalse(report["production_quality_claim"])
        self.assertEqual(len(report["rule_metrics"]), len(COVERAGE))
        for rule_id, metrics in report["rule_metrics"].items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(metrics["true_positive"], 1)
                self.assertEqual(metrics["false_positive"], 0)
                self.assertEqual(metrics["false_negative"], 0)
                self.assertEqual(metrics["true_negative"], 23)
                self.assertEqual(metrics["precision"], 1.0)
                self.assertEqual(metrics["recall"], 1.0)
                self.assertEqual(metrics["false_positive_rate"], 0.0)

    def test_coverage_mappings_are_explicitly_unverified_or_not_applicable(self):
        for rule_id, mapping in COVERAGE.items():
            self.assertIn("domain", mapping)
            self.assertIn("techniques", mapping)
            self.assertIn(mapping["mapping_status"], {
                "analyst_reviewed",
                "suggested_unverified",
                "no_specific_mapping_assigned",
                "not_an_attack_technique",
            })
        reviewed = [
            mapping for mapping in COVERAGE.values()
            if mapping["mapping_status"] == "analyst_reviewed"
        ]
        self.assertGreaterEqual(len(reviewed), 3)
        for mapping in reviewed:
            self.assertTrue(mapping.get("source_url", "").startswith("https://attack.mitre.org/"))
            self.assertTrue(mapping.get("mapping_rationale"))
            self.assertEqual(mapping.get("reviewed_on"), "2026-12-25")
        self.assertEqual(
            run_standard_regression_suite()["execution"],
            {
                "synthetic_metadata_only": True,
                "live_targets_contacted": False,
                "scans_performed": False,
                "samples_executed": False,
                "response_actions_performed": False,
                "deployment_performed": False,
            },
        )


if __name__ == "__main__":
    unittest.main()
