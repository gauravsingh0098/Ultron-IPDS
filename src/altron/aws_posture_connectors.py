"""Bounded read-only AWS Security Hub and Config posture adapters.

Only normalized advisory metadata is returned. Raw findings, account IDs,
resource identifiers and provider payloads are never persisted by these
connectors. No AWS write API is called.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .aws_cloud_connector import AWSCloudTrailConnector

MAX_PAGES = 5
MAX_RESULTS_PER_PAGE = 100
MAX_FINDINGS = MAX_PAGES * MAX_RESULTS_PER_PAGE
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,8}$", re.IGNORECASE)


def _client(session, service_name):
    from botocore.config import Config
    config = Config(
        connect_timeout=5,
        read_timeout=15,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )
    return session.client(service_name, config=config)


def _hash(value: str, prefix: str) -> str:
    return prefix + hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:20]


def _timestamp(value):
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            parsed = datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return ""
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except (TypeError, ValueError, OverflowError):
            return ""
    else:
        return ""
    if parsed.tzinfo is None:
        return ""
    return parsed.astimezone(timezone.utc).isoformat()


def _count(value):
    if not isinstance(value, dict):
        return 0, False
    capped = value.get("CappedCount", 0)
    if isinstance(capped, bool) or not isinstance(capped, int) or capped < 0:
        return 0, True
    return capped, value.get("CapExceeded") is True


class AWSSecurityHubConnector:
    """Read-only Security Hub GetFindings adapter for CVE-backed findings."""

    def __init__(self, client: Any, *, max_pages: int = MAX_PAGES):
        if not callable(getattr(client, "get_findings", None)):
            raise TypeError("Security Hub client must provide get_findings().")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= MAX_PAGES:
            raise ValueError("max_pages must be between 1 and 5.")
        self._client = client
        self._max_pages = max_pages

    @classmethod
    def from_default_credentials(cls, *, region_name=None, profile_name=None, max_pages=MAX_PAGES):
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("AWS API collection requires boto3>=1.34.") from exc
        session = boto3.Session(profile_name=profile_name, region_name=region_name)
        return cls(_client(session, "securityhub"), max_pages=max_pages)

    def collect(self, *, start_time: datetime, end_time: datetime) -> dict:
        start, end = AWSCloudTrailConnector._validate_window(start_time, end_time)
        filters = {
            "UpdatedAt": [{
                "Start": start.isoformat().replace("+00:00", "Z"),
                "End": end.isoformat().replace("+00:00", "Z"),
            }]
        }
        events = []
        pages = 0
        rejected = 0
        token = None
        truncated = False
        while pages < self._max_pages and len(events) < MAX_FINDINGS:
            kwargs = {"Filters": filters, "MaxResults": MAX_RESULTS_PER_PAGE}
            if token:
                kwargs["NextToken"] = token
            response = self._client.get_findings(**kwargs)
            pages += 1
            findings = response.get("Findings", [])
            if not isinstance(findings, list):
                raise ValueError("Security Hub returned an invalid findings collection.")
            for finding in findings[:MAX_RESULTS_PER_PAGE]:
                if len(events) >= MAX_FINDINGS:
                    truncated = True
                    break
                if not isinstance(finding, dict):
                    rejected += 1
                    continue
                finding_id = str(finding.get("Id") or "")[:512]
                observed = _timestamp(finding.get("UpdatedAt") or finding.get("CreatedAt"))
                resources = finding.get("Resources") or []
                resource_id = ""
                if isinstance(resources, list) and resources and isinstance(resources[0], dict):
                    resource_id = str(resources[0].get("Id") or "")[:512]
                vulnerabilities = finding.get("Vulnerabilities") or []
                if not finding_id or not observed or not isinstance(vulnerabilities, list):
                    rejected += 1
                    continue
                accepted_for_finding = 0
                for vulnerability in vulnerabilities[:5]:
                    if not isinstance(vulnerability, dict):
                        continue
                    cve = str(vulnerability.get("VulnerabilityId") or "").upper()
                    if not CVE_RE.fullmatch(cve):
                        continue
                    cvss = vulnerability.get("Cvss") or {}
                    if not isinstance(cvss, dict):
                        cvss = {}
                    score = cvss.get("BaseScore", cvss.get("Score", 0))
                    if isinstance(score, bool):
                        score = 0
                    try:
                        score = float(score)
                    except (TypeError, ValueError, OverflowError):
                        score = 0
                    if not 0 <= score <= 10:
                        score = 0
                    event_key = (resource_id or finding_id) + "|" + cve
                    events.append({
                        "event_id": _hash(event_key, "aws-vuln-"),
                        "event_type": "vulnerability",
                        "observed_at": observed,
                        "host_id": _hash(resource_id or finding_id, "asset-"),
                        "asset_ref": _hash(resource_id or finding_id, "asset-"),
                        "source": "vulnerability_feed",
                        "source_type": "vulnerability",
                        "parse_quality": 90,
                        "cve": cve,
                        "cvss": score,
                        "internet_exposed": False,
                        "known_exploited": False,
                    })
                    accepted_for_finding += 1
                if not accepted_for_finding:
                    rejected += 1
                if len(events) >= MAX_FINDINGS:
                    truncated = True
                    break
            token = response.get("NextToken")
            if not token:
                break
        if token and pages >= self._max_pages:
            truncated = True
        return {
            "provider": "aws_security_hub",
            "collection_mode": "live_read_only_api",
            "pages_read": pages,
            "accepted": len(events),
            "rejected": rejected,
            "truncated": truncated,
            "events": events,
            "raw_records_retained": False,
            "authority": "advisory_only",
            "response_actions_performed": False,
            "known_exploited_enrichment": False,
        }

    def analyze(self, brain, **collect_kwargs) -> dict:
        result = self.collect(**collect_kwargs)
        analysis = brain.analyze_telemetry_batch(result["events"]) if result["events"] else {
            "accepted": 0, "findings": 0, "rejected": 0,
        }
        return {"collection": {k: v for k, v in result.items() if k != "events"},
                "analysis": analysis, "response_actions_performed": False}


class AWSConfigPostureConnector:
    """Read-only AWS Config aggregate compliance summary adapter."""

    def __init__(self, client, *, region_name="unknown"):
        if not callable(getattr(client, "get_compliance_summary_by_config_rule", None)):
            raise TypeError("AWS Config client must provide get_compliance_summary_by_config_rule().")
        self._client = client
        self.region_name = str(region_name or "unknown")[:64]

    @classmethod
    def from_default_credentials(cls, *, region_name=None, profile_name=None):
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("AWS API collection requires boto3>=1.34.") from exc
        session = boto3.Session(profile_name=profile_name, region_name=region_name)
        return cls(_client(session, "config"), region_name=region_name or session.region_name or "unknown")

    def collect(self) -> dict:
        response = self._client.get_compliance_summary_by_config_rule()
        summary = response.get("ComplianceSummary") or {}
        by_rule = summary.get("ComplianceSummaryByConfigRule") or {}
        compliant, compliant_capped = _count(by_rule.get("CompliantRuleCount"))
        noncompliant, noncompliant_capped = _count(by_rule.get("NonCompliantRuleCount"))
        insufficient, insufficient_capped = _count(by_rule.get("InsufficientDataRuleCount"))
        not_applicable, not_applicable_capped = _count(by_rule.get("NotApplicableRuleCount"))
        timestamp = _timestamp(summary.get("ComplianceSummaryTimestamp"))
        total = compliant + noncompliant
        truncated = compliant_capped or noncompliant_capped or insufficient_capped or not_applicable_capped
        events = []
        reason = ""
        if not timestamp:
            reason = "AWS Config returned no valid compliance summary timestamp."
        elif total <= 0:
            reason = "AWS Config has no compliant/non-compliant rule results to score."
        elif truncated:
            reason = "AWS Config summary counts were capped; posture score withheld."
        else:
            score = round((compliant / total) * 100)
            event_key = f"{self.region_name}|{timestamp}|{compliant}|{noncompliant}|{insufficient}|{not_applicable}"
            events.append({
                "event_id": _hash(event_key, "aws-config-"),
                "event_type": "posture",
                "observed_at": timestamp,
                "host_id": _hash(self.region_name, "aws-region-"),
                "asset_ref": _hash(self.region_name, "aws-region-"),
                "source": "cloud_audit",
                "source_type": "cloud",
                "parse_quality": 90,
                "posture_score": score,
                "failed_controls": min(noncompliant, 10000),
            })
        return {
            "provider": "aws_config",
            "collection_mode": "live_read_only_api",
            "accepted": len(events),
            "compliant_rules": compliant,
            "noncompliant_rules": noncompliant,
            "insufficient_data_rules": insufficient,
            "not_applicable_rules": not_applicable,
            "truncated": truncated,
            "reason": reason,
            "events": events,
            "raw_records_retained": False,
            "authority": "advisory_only",
            "response_actions_performed": False,
        }

    def analyze(self, brain) -> dict:
        result = self.collect()
        analysis = brain.analyze_telemetry_batch(result["events"]) if result["events"] else {
            "accepted": 0, "findings": 0, "rejected": 0,
        }
        return {"collection": {k: v for k, v in result.items() if k != "events"},
                "analysis": analysis, "response_actions_performed": False}


class AWSInspectorConnector:
    """Read-only Amazon Inspector2 package-vulnerability findings adapter."""

    def __init__(self, client, *, max_pages: int = MAX_PAGES):
        if not callable(getattr(client, "list_findings", None)):
            raise TypeError("Inspector2 client must provide list_findings().")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= MAX_PAGES:
            raise ValueError("max_pages must be between 1 and 5.")
        self._client = client
        self._max_pages = max_pages

    @classmethod
    def from_default_credentials(cls, *, region_name=None, profile_name=None, max_pages=MAX_PAGES):
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("AWS API collection requires boto3>=1.34.") from exc
        session = boto3.Session(profile_name=profile_name, region_name=region_name)
        return cls(_client(session, "inspector2"), max_pages=max_pages)

    def collect(self, *, start_time: datetime, end_time: datetime) -> dict:
        start, end = AWSCloudTrailConnector._validate_window(start_time, end_time)
        filters = {
            "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
            "updatedAt": [{
                "startInclusive": int(start.timestamp()),
                "endInclusive": int(end.timestamp()),
            }],
        }
        events = []
        pages = 0
        rejected = 0
        token = None
        truncated = False
        while pages < self._max_pages and len(events) < MAX_FINDINGS:
            kwargs = {"filterCriteria": filters, "maxResults": MAX_RESULTS_PER_PAGE}
            if token:
                kwargs["nextToken"] = token
            response = self._client.list_findings(**kwargs)
            pages += 1
            findings = response.get("findings", [])
            if not isinstance(findings, list):
                raise ValueError("Inspector2 returned an invalid findings collection.")
            for finding in findings[:MAX_RESULTS_PER_PAGE]:
                if len(events) >= MAX_FINDINGS:
                    truncated = True
                    break
                if not isinstance(finding, dict):
                    rejected += 1
                    continue
                details = finding.get("packageVulnerabilityDetails") or {}
                if not isinstance(details, dict):
                    rejected += 1
                    continue
                cve = str(details.get("vulnerabilityId") or "").upper()
                observed = _timestamp(
                    finding.get("lastObservedAt") or finding.get("updatedAt")
                    or finding.get("firstObservedAt")
                )
                resources = finding.get("resources") or []
                resource_id = ""
                if isinstance(resources, list) and resources and isinstance(resources[0], dict):
                    resource_id = str(resources[0].get("id") or "")[:512]
                finding_arn = str(finding.get("findingArn") or "")[:512]
                if not CVE_RE.fullmatch(cve) or not observed or not (resource_id or finding_arn):
                    rejected += 1
                    continue
                cvss_entries = details.get("cvss") or []
                scores = []
                if isinstance(cvss_entries, list):
                    for entry in cvss_entries[:10]:
                        if not isinstance(entry, dict):
                            continue
                        score = entry.get("baseScore")
                        if isinstance(score, bool):
                            continue
                        try:
                            score = float(score)
                        except (TypeError, ValueError, OverflowError):
                            continue
                        if 0 <= score <= 10:
                            scores.append(score)
                exploitability = finding.get("exploitabilityDetails") or {}
                if not isinstance(exploitability, dict):
                    exploitability = {}
                last_known_exploit = exploitability.get("lastKnownExploitAt")
                events.append({
                    "event_id": _hash((resource_id or finding_arn) + "|" + cve, "aws-vuln-"),
                    "event_type": "vulnerability",
                    "observed_at": observed,
                    "host_id": _hash(resource_id or finding_arn, "asset-"),
                    "asset_ref": _hash(resource_id or finding_arn, "asset-"),
                    "source": "vulnerability_feed",
                    "source_type": "vulnerability",
                    "parse_quality": 95,
                    "cve": cve,
                    "cvss": max(scores) if scores else 0,
                    "internet_exposed": False,
                    "known_exploited": last_known_exploit not in (None, "", 0),
                })
            token = response.get("nextToken")
            if not token:
                break
        if token and pages >= self._max_pages:
            truncated = True
        return {
            "provider": "aws_inspector2",
            "collection_mode": "live_read_only_api",
            "pages_read": pages,
            "accepted": len(events),
            "rejected": rejected,
            "truncated": truncated,
            "events": events,
            "raw_records_retained": False,
            "authority": "advisory_only",
            "response_actions_performed": False,
            "finding_type": "PACKAGE_VULNERABILITY",
            "known_exploited_source": "exploitabilityDetails.lastKnownExploitAt",
        }

    def analyze(self, brain, **collect_kwargs) -> dict:
        result = self.collect(**collect_kwargs)
        analysis = brain.analyze_telemetry_batch(result["events"]) if result["events"] else {
            "accepted": 0, "findings": 0, "rejected": 0,
        }
        return {"collection": {k: v for k, v in result.items() if k != "events"},
                "analysis": analysis, "response_actions_performed": False}


def merge_aws_vulnerability_events(events: list[dict]) -> list[dict]:
    """Merge duplicate resource/CVE observations from Security Hub and Inspector2."""
    merged = []
    positions = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        event_id = event.get("event_id")
        if event.get("event_type") != "vulnerability" or not isinstance(event_id, str) or not event_id:
            merged.append(dict(event))
            continue
        position = positions.get(event_id)
        if position is None:
            positions[event_id] = len(merged)
            merged.append(dict(event))
            continue
        current = merged[position]
        try:
            current["cvss"] = max(float(current.get("cvss", 0)), float(event.get("cvss", 0)))
        except (TypeError, ValueError, OverflowError):
            pass
        current["known_exploited"] = bool(current.get("known_exploited")) or bool(
            event.get("known_exploited")
        )
        current["internet_exposed"] = bool(current.get("internet_exposed")) or bool(
            event.get("internet_exposed")
        )
        if str(event.get("observed_at", "")) > str(current.get("observed_at", "")):
            current["observed_at"] = event.get("observed_at")
        try:
            current["parse_quality"] = max(
                int(current.get("parse_quality", 0)), int(event.get("parse_quality", 0))
            )
        except (TypeError, ValueError, OverflowError):
            pass
    return merged
