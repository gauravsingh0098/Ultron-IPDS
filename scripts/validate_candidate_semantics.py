"""Validate a stored detection candidate against offline positive/negative fixtures.

Fixture files must contain synthetic, non-sensitive data. This command records
only the bounded validation report and candidate digest; it never deploys rules.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from altron.detection_engineering import DetectionEngineeringRegistry

MAX_FIXTURE_DOCUMENT_BYTES = 1024 * 1024
BINARY_FIELDS = (
    "positive_fixture", "negative_fixture", "positive_pcap", "negative_pcap",
)


def load_fixtures(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Fixture path must be a regular non-symlink file.")
    raw = path.read_bytes()
    if not raw or len(raw) > MAX_FIXTURE_DOCUMENT_BYTES:
        raise ValueError("Fixture document must be between 1 byte and 1 MiB.")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Fixture document must be a JSON object.")
    for field in BINARY_FIELDS:
        if field in value:
            encoded = value[field]
            if not isinstance(encoded, str):
                raise ValueError(f"{field} must be base64 text.")
            try:
                value[field] = base64.b64decode(encoded, validate=True)
            except (ValueError, base64.binascii.Error) as exc:
                raise ValueError(f"{field} is not valid base64.") from exc
    return value


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rule-id", required=True)
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--database", default="logs/ultron_detection_engineering.sqlite3")
    parser.add_argument("--actor", default="operator")
    parser.add_argument("--suricata-config")
    args = parser.parse_args(argv)

    try:
        fixtures = load_fixtures(args.fixtures)
        registry = DetectionEngineeringRegistry(args.database)
        report = registry.validate_candidate_semantics(
            args.rule_id, fixtures, actor=args.actor,
            suricata_config=args.suricata_config,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report.get("available") is True and report.get("valid") is True else 1
    except Exception as exc:
        print(
            json.dumps({
                "valid": False,
                "error": type(exc).__name__,
                "message": str(exc)[:400],
                "deployment_performed": False,
            }, indent=2, sort_keys=True),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
