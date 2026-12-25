"""Run opt-in, read-only AWS CloudTrail telemetry collection.

The script uses boto3's standard credential chain and never persists credentials
or raw CloudTrail records. It is inert unless explicitly invoked by an operator.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from altron import AltronBrain, AltronPolicy
from altron.aws_cloud_connector import (
    AWSCloudTrailConnector,
    AWSCloudTrailPollingWorker,
)


def _summary(result: dict) -> dict:
    collection = result.get("collection", {})
    analysis = result.get("analysis", {})
    return {
        "provider": collection.get("provider", "aws_cloudtrail"),
        "collection_mode": collection.get("collection_mode", "live_read_only_api"),
        "pages_read": collection.get("pages_read", 0),
        "accepted": collection.get("accepted", 0),
        "rejected": collection.get("rejected", 0),
        "truncated": collection.get("truncated", False),
        "findings": analysis.get("findings", 0),
        "authority": "advisory_only",
        "response_actions_performed": False,
        "raw_records_retained": False,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", help="AWS region for CloudTrail lookup")
    parser.add_argument("--profile", help="Optional AWS shared-config profile name")
    parser.add_argument("--interval-seconds", type=int, default=300)
    parser.add_argument("--lookback-minutes", type=int, default=15)
    parser.add_argument("--once", action="store_true", help="Collect one bounded window and exit")
    args = parser.parse_args(argv)

    brain = None
    worker = None
    policy_directory = tempfile.TemporaryDirectory(prefix="ultron-aws-policy-")
    try:
        connector = AWSCloudTrailConnector.from_default_credentials(
            region_name=args.region, profile_name=args.profile
        )
        policy = AltronPolicy(str(Path(policy_directory.name) / "policy.json"))
        brain = AltronBrain(policy=policy)
        worker = AWSCloudTrailPollingWorker(
            connector, brain,
            interval_seconds=args.interval_seconds,
            initial_lookback_minutes=args.lookback_minutes,
        )
        if args.once:
            print(json.dumps(_summary(worker.collect_once()), indent=2, sort_keys=True))
            return 0

        worker.start()
        print(json.dumps({
            "status": "started",
            "worker": worker.status(),
            "note": "Press Ctrl+C to stop. Collection is read-only and advisory.",
        }, indent=2, sort_keys=True))
        stopped = threading.Event()
        try:
            while not stopped.wait(1):
                pass
        except KeyboardInterrupt:
            pass
        return 0
    except Exception as exc:
        print(
            "AWS CloudTrail collection failed: " + type(exc).__name__,
            file=sys.stderr,
        )
        return 2
    finally:
        if worker is not None:
            worker.stop(timeout_seconds=10)
        if brain is not None:
            brain.close()
        policy_directory.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
