"""One-shot, read-only AWS Security Hub, Inspector2 and Config collection."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from altron import AltronBrain, AltronPolicy
from altron.aws_posture_connectors import (
    AWSSecurityHubConnector,
    AWSConfigPostureConnector,
    AWSInspectorConnector,
    merge_aws_vulnerability_events,
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--lookback-hours", type=int, default=24)
    parser.add_argument("--skip-security-hub", action="store_true")
    parser.add_argument("--skip-config", action="store_true")
    parser.add_argument("--skip-inspector", action="store_true")
    args = parser.parse_args(argv)
    if not 1 <= args.lookback_hours <= 24 * 90:
        parser.error("--lookback-hours must be between 1 and 2160.")
    if args.skip_security_hub and args.skip_config and args.skip_inspector:
        parser.error("At least one AWS posture source must be selected.")

    brain = None
    policy_directory = tempfile.TemporaryDirectory(prefix="ultron-aws-posture-policy-")
    summaries = {}
    events = []
    errors = {}
    try:
        policy = AltronPolicy(str(Path(policy_directory.name) / "policy.json"))
        brain = AltronBrain(policy=policy)
        end = datetime.now(timezone.utc) - timedelta(minutes=1)
        start = end - timedelta(hours=args.lookback_hours)

        if not args.skip_security_hub:
            try:
                connector = AWSSecurityHubConnector.from_default_credentials(
                    region_name=args.region, profile_name=args.profile
                )
                result = connector.collect(start_time=start, end_time=end)
                summaries["security_hub"] = {
                    key: result[key] for key in (
                        "pages_read", "accepted", "rejected", "truncated",
                        "known_exploited_enrichment",
                    )
                }
                events.extend(result["events"])
            except Exception as exc:
                errors["security_hub"] = type(exc).__name__

        if not args.skip_config:
            try:
                connector = AWSConfigPostureConnector.from_default_credentials(
                    region_name=args.region, profile_name=args.profile
                )
                result = connector.collect()
                summaries["config"] = {
                    key: result[key] for key in (
                        "accepted", "compliant_rules", "noncompliant_rules",
                        "insufficient_data_rules", "not_applicable_rules",
                        "truncated", "reason",
                    )
                }
                events.extend(result["events"])
            except Exception as exc:
                errors["config"] = type(exc).__name__

        if not args.skip_inspector:
            try:
                connector = AWSInspectorConnector.from_default_credentials(
                    region_name=args.region, profile_name=args.profile
                )
                result = connector.collect(start_time=start, end_time=end)
                summaries["inspector2"] = {
                    key: result[key] for key in (
                        "pages_read", "accepted", "rejected", "truncated",
                        "finding_type", "known_exploited_source",
                    )
                }
                events.extend(result["events"])
            except Exception as exc:
                errors["inspector2"] = type(exc).__name__

        events = merge_aws_vulnerability_events(events)
        analysis = brain.analyze_telemetry_batch(events) if events else {
            "accepted": 0, "findings": 0, "rejected": 0,
        }
        analysis_summary = {
            "accepted": int(analysis.get("accepted", 0)),
            "rejected": int(analysis.get("rejected", 0)),
            "findings": int(analysis.get("findings", 0)),
            "authority": "advisory_only",
        }
        print(json.dumps({
            "region": args.region,
            "sources": summaries,
            "source_errors": errors,
            "analysis": analysis_summary,
            "normalized_events_submitted": len(events),
            "authority": "advisory_only",
            "response_actions_performed": False,
            "raw_provider_records_retained": False,
        }, indent=2, sort_keys=True))
        return 1 if errors else 0
    except Exception as exc:
        print(json.dumps({
            "error": type(exc).__name__,
            "authority": "advisory_only",
            "response_actions_performed": False,
        }), file=sys.stderr)
        return 2
    finally:
        policy_directory.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
