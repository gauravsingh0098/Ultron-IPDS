"""Read-only, bounded AWS CloudTrail API connector.

Uses boto3's standard credential provider chain (environment, shared config,
web identity or instance/task role). No access keys are accepted by this module.
Only allowlisted CloudTrail events are normalized; raw provider records are
never returned or persisted. The connector never performs AWS write operations.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .provider_audit_adapters import ProviderAuditExportAdapter

MAX_LOOKUP_PAGES = 5
MAX_RESULTS_PER_PAGE = 50
MAX_LOOKBACK_DAYS = 90


class AWSCloudTrailConnector:
    """Bounded read-only CloudTrail lookup_events client."""

    def __init__(self, client: Any, *, max_pages: int = MAX_LOOKUP_PAGES):
        if not callable(getattr(client, "lookup_events", None)):
            raise TypeError("CloudTrail client must provide lookup_events().")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int):
            raise ValueError("max_pages must be an integer.")
        if not 1 <= max_pages <= MAX_LOOKUP_PAGES:
            raise ValueError(f"max_pages must be between 1 and {MAX_LOOKUP_PAGES}.")
        self._client = client
        self._max_pages = max_pages

    @classmethod
    def from_default_credentials(cls, *, region_name: str | None = None,
                                 profile_name: str | None = None,
                                 max_pages: int = MAX_LOOKUP_PAGES):
        """Create a boto3 client using its standard credential chain."""
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError(
                "AWS API collection requires boto3; install boto3>=1.34."
            ) from exc
        session = boto3.Session(profile_name=profile_name, region_name=region_name)
        return cls(session.client("cloudtrail"), max_pages=max_pages)

    @staticmethod
    def _validate_window(start_time: datetime, end_time: datetime) -> tuple[datetime, datetime]:
        if not isinstance(start_time, datetime) or not isinstance(end_time, datetime):
            raise ValueError("start_time and end_time must be timezone-aware datetimes.")
        if start_time.tzinfo is None or end_time.tzinfo is None:
            raise ValueError("start_time and end_time must be timezone-aware datetimes.")
        start = start_time.astimezone(timezone.utc)
        end = end_time.astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        if end <= start or end > now + timedelta(minutes=5):
            raise ValueError("Invalid CloudTrail time window.")
        if end - start > timedelta(days=MAX_LOOKBACK_DAYS):
            raise ValueError(f"CloudTrail lookback is limited to {MAX_LOOKBACK_DAYS} days.")
        return start, end

    def collect(self, *, start_time: datetime, end_time: datetime,
                lookup_attributes: list[dict[str, str]] | None = None) -> dict:
        start, end = self._validate_window(start_time, end_time)
        if lookup_attributes is not None:
            if not isinstance(lookup_attributes, list) or len(lookup_attributes) > 1:
                raise ValueError("At most one CloudTrail lookup attribute is allowed.")
            allowed = {"EventName", "EventSource", "Username", "ResourceType", "ResourceName"}
            for item in lookup_attributes:
                if (not isinstance(item, dict) or set(item) != {"AttributeKey", "AttributeValue"}
                        or item["AttributeKey"] not in allowed
                        or not isinstance(item["AttributeValue"], str)
                        or not re.fullmatch(r"[A-Za-z0-9_.:/@+=,-]{1,256}", item["AttributeValue"])):
                    raise ValueError("Unsupported or malformed CloudTrail lookup attribute.")

        kwargs = {"StartTime": start, "EndTime": end, "MaxResults": MAX_RESULTS_PER_PAGE}
        if lookup_attributes:
            kwargs["LookupAttributes"] = lookup_attributes

        records: list[dict] = []
        pages = 0
        truncated = False
        token = None
        while pages < self._max_pages:
            if token:
                kwargs["NextToken"] = token
            response = self._client.lookup_events(**kwargs)
            pages += 1
            batch = response.get("Events", [])
            if not isinstance(batch, list):
                raise ValueError("CloudTrail returned an invalid Events page.")
            for item in batch:
                if not isinstance(item, dict):
                    continue
                raw = item.get("CloudTrailEvent")
                if not isinstance(raw, str) or len(raw) > 256 * 1024:
                    continue
                try:
                    decoded = json.loads(raw)
                except (TypeError, json.JSONDecodeError):
                    continue
                if isinstance(decoded, dict):
                    records.append(decoded)
                    if len(records) >= 2000:
                        truncated = True
                        break
            if truncated:
                break
            token = response.get("NextToken")
            if not token:
                break
        if token and pages >= self._max_pages:
            truncated = True

        normalized = ProviderAuditExportAdapter.parse_aws_cloudtrail({"Records": records})
        return {
            "events": normalized["events"], "accepted": normalized["accepted"],
            "rejected": normalized["rejected"], "provider": "aws_cloudtrail",
            "collection_mode": "live_read_only_api", "api_calls_performed": True,
            "credentials_used": True, "raw_records_retained": False,
            "pages_read": pages, "truncated": truncated,
            "window_start": start.isoformat(), "window_end": end.isoformat(),
            "authority": "advisory_only", "response_actions_performed": False,
        }

    def analyze(self, brain: Any, **collect_kwargs) -> dict:
        """Collect and pass normalized events to the existing advisory detector."""
        if not callable(getattr(brain, "analyze_telemetry_batch", None)):
            raise TypeError("brain must provide analyze_telemetry_batch().")
        collected = self.collect(**collect_kwargs)
        analysis = (
            brain.analyze_telemetry_batch(collected["events"])
            if collected["events"] else {
                "accepted": 0, "rejected": 0, "findings": 0,
                "results": [], "authority": "advisory_only",
            }
        )
        return {
            "collection": {key: value for key, value in collected.items() if key != "events"},
            "analysis": analysis, "authority": "advisory_only",
            "response_actions_performed": False,
        }
