"""Validate one operator-supplied rule candidate in isolated GitHub Actions CI.

Only native syntax/configuration checks are performed. Candidate text is read
from environment variables so workflow expressions are never interpolated into
shell source. The report intentionally excludes the candidate body.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any


def build_report(rule_format: str, content: str, validator: Any = None) -> dict:
    from altron.native_rule_validation import NativeRuleValidator

    engine = validator or NativeRuleValidator(timeout_seconds=20)
    encoded = content.encode("utf-8") if isinstance(content, str) else b""
    digest = hashlib.sha256(encoded).hexdigest() if encoded else ""
    report = {
        "schema_version": 1,
        "rule_format": str(rule_format or "").strip().lower(),
        "candidate_sha256": digest,
        "candidate_bytes": len(encoded),
        "validation_scope": "native_syntax_and_configuration_only",
        "deployment_performed": False,
        "target_scanned": False,
        "malware_sample_executed": False,
    }
    try:
        result = engine.validate(
            rule_format,
            content,
            suricata_config=os.environ.get("SURICATA_CONFIG") or None,
        )
        report["validation"] = result
        report["valid"] = result.get("available") is True and result.get("valid") is True
    except Exception as exc:
        report["valid"] = False
        report["validation"] = {
            "valid": False,
            "available": True,
            "error": f"Validation could not complete: {type(exc).__name__}: {str(exc)[:500]}",
            "native_engine_executed": False,
            "deployment_performed": False,
            "target_scanned": False,
            "malware_sample_executed": False,
        }
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="validation-report.json")
    args = parser.parse_args(argv)

    rule_format = os.environ.get("ULTRON_RULE_FORMAT", "")
    content = os.environ.get("ULTRON_RULE_CONTENT", "")
    report = build_report(rule_format, content)
    report["workflow_run_id"] = os.environ.get("GITHUB_RUN_ID", "")
    report["workflow_run_attempt"] = os.environ.get("GITHUB_RUN_ATTEMPT", "")

    output = Path(args.output)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Format: {report['rule_format'] or 'unknown'}")
    print(f"Candidate SHA-256: {report['candidate_sha256'] or 'unavailable'}")
    print(f"Candidate bytes: {report['candidate_bytes']}")
    print(f"Native validation: {'PASS' if report.get('valid') else 'FAIL'}")
    print("Deployment: not performed")
    print("Target scan: not performed")
    print("Malware execution: not performed")
    validation = report.get("validation", {})
    if validation.get("error"):
        print(f"Validator message: {str(validation['error'])[:500]}")
    return 0 if report.get("valid") else 1


if __name__ == "__main__":
    sys.exit(main())
