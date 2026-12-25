"""Import a bounded local Suricata EVE JSONL export into ULTRON advisory analysis."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from altron import AltronBrain, AltronPolicy, SuricataEVEAdapter


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eve_file", help="Local Suricata eve.json JSONL file (maximum 5 MiB)")
    args = parser.parse_args(argv)

    brain = None
    policy_directory = tempfile.TemporaryDirectory(prefix="ultron-suricata-policy-")
    try:
        parsed = SuricataEVEAdapter.collect_file(args.eve_file)
        policy = AltronPolicy(str(Path(policy_directory.name) / "policy.json"))
        brain = AltronBrain(policy=policy)
        analysis = brain.analyze_telemetry_batch(parsed["events"]) if parsed["events"] else {
            "accepted": 0, "findings": 0, "rejected": 0,
        }
        print(json.dumps({
            "provider": parsed["provider"],
            "source_format": parsed["source_format"],
            "lines_read": parsed["lines_read"],
            "accepted_events": parsed["accepted"],
            "rejected_records": parsed["rejected"],
            "ignored_non_alert": parsed["ignored_non_alert"],
            "truncated": parsed["truncated"],
            "analysis": {
                "accepted": int(analysis.get("accepted", 0)),
                "rejected": int(analysis.get("rejected", 0)),
                "findings": int(analysis.get("findings", 0)),
            },
            "raw_records_retained": False,
            "payloads_retained": False,
            "authority": "advisory_only",
            "response_actions_performed": False,
        }, indent=2, sort_keys=True))
        return 1 if parsed["rejected"] else 0
    except Exception as exc:
        print(json.dumps({
            "error": type(exc).__name__,
            "authority": "advisory_only",
            "response_actions_performed": False,
        }), file=sys.stderr)
        return 2
    finally:
        if brain is not None:
            brain.store.close()
        policy_directory.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
