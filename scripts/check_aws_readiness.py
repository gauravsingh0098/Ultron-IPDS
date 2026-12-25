"""Sanitized read-only AWS account and service readiness preflight.

This command performs one minimal read-only call per selected AWS service.
It never enables services, changes configuration, retains or emits findings, or
prints account IDs, ARNs, credentials, resource identifiers or provider payloads.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _error_code(exc) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        error = response.get("Error")
        if isinstance(error, dict):
            code = str(error.get("Code") or "")
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", code):
                return code
    return type(exc).__name__[:80]


def _principal_type(arn: str) -> str:
    parts = str(arn or "").split(":")
    if len(parts) < 6 or parts[2] not in {"iam", "sts"}:
        return "unknown"
    resource = parts[5]
    if resource.startswith("role/") or ":assumed-role/" in str(arn):
        return "role"
    if resource.startswith("user/") or ":user/" in str(arn):
        return "user"
    if resource == "root":
        return "root"
    return "unknown"


def run_readiness_check(session, region: str, *, now=None) -> dict:
    if not isinstance(region, str) or not re.fullmatch(r"[a-z]{2}(?:-gov)?-[a-z]+-\d", region):
        raise ValueError("A valid AWS region is required.")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware.")
    current = current.astimezone(timezone.utc)
    end = current - timedelta(seconds=30)
    start = end - timedelta(minutes=5)

    from botocore.config import Config
    config = Config(
        connect_timeout=5,
        read_timeout=10,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )

    sts = session.client("sts", config=config)
    identity = sts.get_caller_identity()
    account = str(identity.get("Account") or "")
    arn = str(identity.get("Arn") or "")
    if not re.fullmatch(r"\d{12}", account) or not arn:
        raise RuntimeError("AWS identity response is incomplete.")
    account_ref = "aws-account-" + hashlib.sha256(account.encode("ascii")).hexdigest()[:16]

    probes = {
        "cloudtrail": lambda: session.client("cloudtrail", region_name=region, config=config).lookup_events(
            StartTime=start, EndTime=end, MaxResults=1
        ),
        "security_hub": lambda: session.client("securityhub", region_name=region, config=config).get_findings(
            MaxResults=1
        ),
        "inspector2": lambda: session.client("inspector2", region_name=region, config=config).list_findings(
            maxResults=1,
            filterCriteria={"findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}]},
        ),
        "config": lambda: session.client("config", region_name=region, config=config).get_compliance_summary_by_config_rule(),
    }
    services = {}
    for name, probe in probes.items():
        try:
            probe()
            services[name] = {"status": "accessible", "error_code": ""}
        except Exception as exc:
            services[name] = {"status": "unavailable_or_denied", "error_code": _error_code(exc)}

    return {
        "region": region,
        "identity": {
            "authenticated": True,
            "account_ref": account_ref,
            "principal_type": _principal_type(arn),
        },
        "services": services,
        "probe_window_seconds": 300,
        "max_results_per_service_probe": 1,
        "read_only": True,
        "services_enabled_or_modified": False,
        "findings_persisted_or_emitted": False,
        "account_ids_or_arns_emitted": False,
        "credentials_emitted": False,
        "authority": "advisory_only",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile", help="Optional AWS shared-config profile.")
    args = parser.parse_args(argv)
    try:
        import boto3
    except ImportError:
        print(json.dumps({"error": "boto3_required", "read_only": True}), file=sys.stderr)
        return 2
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        report = run_readiness_check(session, args.region)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if all(item["status"] == "accessible" for item in report["services"].values()) else 1
    except Exception as exc:
        print(json.dumps({
            "error": _error_code(exc),
            "authenticated": False,
            "read_only": True,
            "credentials_emitted": False,
        }), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
