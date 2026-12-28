"""Read-only, bounded AWS CloudTrail API connector.

Uses boto3's standard credential provider chain (environment, shared config,
web identity or instance/task role). No access keys are accepted by this module.
Only allowlisted CloudTrail events are normalized; raw provider records are
never returned or persisted. The connector never performs AWS write operations.
"""
from __future__ import annotations

import json
import re
import threading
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
            from botocore.config import Config
        except ImportError as exc:
            raise RuntimeError(
                "AWS API collection requires boto3; install boto3>=1.34."
            ) from exc
        session = boto3.Session(profile_name=profile_name, region_name=region_name)
        request_config = Config(
            connect_timeout=5,
            read_timeout=15,
            retries={"total_max_attempts": 1, "mode": "standard"},
        )
        return cls(
            session.client("cloudtrail", config=request_config),
            max_pages=max_pages,
        )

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


class AWSCloudTrailPollingWorker:
    """Opt-in in-process CloudTrail poller with bounded windows and clean shutdown.

    The worker is inert until start() is called. It keeps only an in-memory
    watermark and summary metadata; credentials and raw CloudTrail records are
    never persisted. Collection remains advisory and read-only.
    """

    MIN_INTERVAL_SECONDS = 60
    MAX_INTERVAL_SECONDS = 3600
    MAX_INITIAL_LOOKBACK_MINUTES = 1440
    MAX_OVERLAP_SECONDS = 600

    def __init__(self, connector: AWSCloudTrailConnector, brain: Any, *,
                 interval_seconds: int = 300, initial_lookback_minutes: int = 15,
                 overlap_seconds: int = 120, clock=None):
        if not isinstance(connector, AWSCloudTrailConnector):
            raise TypeError("connector must be an AWSCloudTrailConnector.")
        if not callable(getattr(brain, "analyze_telemetry_batch", None)):
            raise TypeError("brain must provide analyze_telemetry_batch().")
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int)
                or not self.MIN_INTERVAL_SECONDS <= interval_seconds <= self.MAX_INTERVAL_SECONDS):
            raise ValueError("interval_seconds must be between 60 and 3600.")
        if (isinstance(initial_lookback_minutes, bool)
                or not isinstance(initial_lookback_minutes, int)
                or not 1 <= initial_lookback_minutes <= self.MAX_INITIAL_LOOKBACK_MINUTES):
            raise ValueError("initial_lookback_minutes must be between 1 and 1440.")
        if (isinstance(overlap_seconds, bool) or not isinstance(overlap_seconds, int)
                or not 0 <= overlap_seconds <= self.MAX_OVERLAP_SECONDS):
            raise ValueError("overlap_seconds must be between 0 and 600.")
        self.connector = connector
        self.brain = brain
        self.interval_seconds = interval_seconds
        self.initial_lookback_minutes = initial_lookback_minutes
        self.overlap_seconds = overlap_seconds
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.RLock()
        self._collect_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = None
        self._last_successful_end = None
        self._collections = 0
        self._failures = 0
        self._consecutive_failures = 0
        self._last_attempt_at = ""
        self._last_success_at = ""
        self._last_error_type = ""
        self._last_summary = {}

    def collect_once(self) -> dict:
        """Collect one bounded window; advances the watermark only on success."""
        with self._collect_lock:
            now = self.clock()
            if not isinstance(now, datetime) or now.tzinfo is None:
                raise ValueError("Polling clock must return a timezone-aware datetime.")
            end = now.astimezone(timezone.utc) - timedelta(minutes=1)
            with self._lock:
                previous_end = self._last_successful_end
            if previous_end is None:
                start = end - timedelta(minutes=self.initial_lookback_minutes)
            else:
                start = previous_end - timedelta(seconds=self.overlap_seconds)
            if start >= end:
                raise ValueError("Polling clock has not advanced beyond the last collection window.")
            result = self.connector.analyze(
                self.brain, start_time=start, end_time=end
            )
            collection = result.get("collection", {})
            analysis = result.get("analysis", {})
            summary = {
                "provider": "aws_cloudtrail",
                "pages_read": int(collection.get("pages_read", 0)),
                "accepted": int(collection.get("accepted", 0)),
                "rejected": int(collection.get("rejected", 0)),
                "findings": int(analysis.get("findings", 0)),
                "truncated": collection.get("truncated") is True,
                "authority": "advisory_only",
                "response_actions_performed": False,
            }
            completed_at = self.clock()
            if not isinstance(completed_at, datetime) or completed_at.tzinfo is None:
                raise ValueError("Polling clock must return a timezone-aware datetime.")
            completed_at = completed_at.astimezone(timezone.utc).isoformat()
            with self._lock:
                self._last_successful_end = end
                self._collections += 1
                self._last_success_at = completed_at
                self._last_attempt_at = completed_at
                self._consecutive_failures = 0
                self._last_error_type = ""
                self._last_summary = summary
            return result

    def _run(self):
        while not self._stop_event.is_set():
            try:
                self.collect_once()
            except Exception as exc:
                try:
                    attempted_at = self.clock()
                    if not isinstance(attempted_at, datetime) or attempted_at.tzinfo is None:
                        attempted_at = None
                    else:
                        attempted_at = attempted_at.astimezone(timezone.utc).isoformat()
                except Exception:
                    attempted_at = None
                with self._lock:
                    self._failures += 1
                    self._consecutive_failures += 1
                    self._last_attempt_at = attempted_at or ""
                    self._last_error_type = type(exc).__name__
                    self._last_summary = {
                        "status": "collection_error",
                        "authority": "advisory_only",
                        "response_actions_performed": False,
                    }
            if self._stop_event.wait(self.interval_seconds):
                break

    def start(self) -> dict:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self.status()
            self._stop_event = threading.Event()
            self._thread = threading.Thread(
                target=self._run, name="ultron-aws-cloudtrail", daemon=True
            )
            self._thread.start()
        return self.status()

    def stop(self, timeout_seconds: int = 25) -> dict:
        if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int)
                or not 0 <= timeout_seconds <= 30):
            raise ValueError("timeout_seconds must be between 0 and 30.")
        with self._lock:
            thread = self._thread
            if thread is None:
                return self.status()
            self._stop_event.set()
        if thread is not threading.current_thread():
            thread.join(timeout_seconds)
        result = self.status()
        result["stop_timed_out"] = bool(thread.is_alive())
        return result

    def status(self) -> dict:
        with self._lock:
            running = bool(self._thread and self._thread.is_alive())
            last_attempt = self._last_attempt_at
            last_success = self._last_success_at
            failures = self._failures
            consecutive_failures = self._consecutive_failures
            collections = self._collections
            last_error_type = self._last_error_type
            summary = dict(self._last_summary)
        age_seconds = None
        if last_success:
            try:
                now = self.clock()
                if not isinstance(now, datetime) or now.tzinfo is None:
                    raise ValueError("Polling clock must return a timezone-aware datetime.")
                success = datetime.fromisoformat(last_success)
                age_seconds = max(0, int((now.astimezone(timezone.utc) - success).total_seconds()))
            except (TypeError, ValueError, OverflowError):
                age_seconds = None
        freshness_limit = max(self.interval_seconds * 2, self.interval_seconds + 60)
        if not running:
            health_state = "disabled" if not last_attempt else "stopped"
        elif not last_attempt:
            health_state = "starting"
        elif consecutive_failures or summary.get("truncated") is True:
            health_state = "degraded"
        elif age_seconds is None or age_seconds > freshness_limit:
            health_state = "stale"
        else:
            health_state = "healthy"
        return {
            "running": running,
            "enabled": running,
            "mode": "opt_in_read_only_cloudtrail_polling",
            "interval_seconds": self.interval_seconds,
            "initial_lookback_minutes": self.initial_lookback_minutes,
            "overlap_seconds": self.overlap_seconds,
            "collections": collections,
            "failures": failures,
            "consecutive_failures": consecutive_failures,
            "last_attempt_at": last_attempt,
            "last_success_at": last_success,
            "last_success_age_seconds": age_seconds,
            "freshness_limit_seconds": freshness_limit,
            "health_state": health_state,
            "last_error_type": last_error_type,
            "last_summary": summary,
            "authority": "advisory_only",
            "response_actions_available": False,
            "credentials_persisted": False,
            "raw_records_persisted": False,
        }
