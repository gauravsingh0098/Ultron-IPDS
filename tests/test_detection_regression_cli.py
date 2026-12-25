import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class DetectionRegressionCliTests(unittest.TestCase):
    def test_cli_writes_machine_readable_report_and_passes_synthetic_gate(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(root / "src")
            result = subprocess.run(
                [
                    sys.executable,
                    str(root / "scripts" / "run_detection_regression.py"),
                    "--output",
                    str(output),
                ],
                cwd=str(root),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                timeout=15,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(report["regression_gate"]["passed"])
            self.assertEqual(report["suite_id"], "ultron-behaviour-regression-v3")
            self.assertEqual(report["scenario_count"], 24)
            self.assertEqual(len(report["rule_metrics"]), 12)
            self.assertFalse(report["production_quality_claim"])
            self.assertIn("Synthetic fixture regression only",
                          report["regression_gate"]["meaning"])


if __name__ == "__main__":
    unittest.main()
