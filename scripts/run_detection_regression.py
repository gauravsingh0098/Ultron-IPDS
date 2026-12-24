"""Run the deterministic offline behavioural regression suite."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from altron.detection_regression import COVERAGE, run_standard_regression_suite


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", default="detection-regression-report.json",
        help="Path for the JSON regression report.",
    )
    args = parser.parse_args(argv)

    report = run_standard_regression_suite()
    failures = []
    if set(report.get("rule_metrics", {})) != set(COVERAGE):
        failures.append("Regression output did not cover every registered rule.")
    for rule_id, metrics in report.get("rule_metrics", {}).items():
        if metrics.get("false_positive", 0) or metrics.get("false_negative", 0):
            failures.append(f"{rule_id} has a false positive or false negative in the synthetic pack.")
    report["regression_gate"] = {
        "passed": not failures,
        "failures": failures,
        "meaning": "Synthetic fixture regression only; not production efficacy.",
    }

    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report["regression_gate"], sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
