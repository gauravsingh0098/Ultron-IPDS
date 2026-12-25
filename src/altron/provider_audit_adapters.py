"""Bounded offline AWS CloudTrail and Microsoft Entra audit export adapters.

These adapters parse operator-supplied JSON exports only. They do not call cloud
APIs, use credentials, retain account names, or authorize response actions.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from collections.abc import Mapping

MAX_EXPORT_BYTES = 5 * 1024 * 1024
MAX_EVENTS = 100
MAX_RECORDS = 2000

AWS_PRIVILEGE_EVENTS = {
    "attachuserpolicy", "attachrolepolicy", "putuserpolicy", "putrolepolicy",
    "createpolicyversion", "setdefaultpolicyversion", "addusertogroup",
}
AWS_POLICY_EVENTS = {
    "putbucketpolicy", "putpublicaccessblock", "deletepublicaccessblock",
}
ENTRA_ROLE_EVENTS = {
    "add member to role", "add eligible member to role",
    "add member to role in pim", "add eligible member to role in pim",
}
ENTRA_POLICY_EVENTS = {
    "add conditional access policy", "update conditional access policy",
    "delete conditional access policy",
}


def _load_document(document):
    if isinstance(document, bytes):
        if not document or len(document) > MAX_EXPORT_BYTES:
            raise ValueError("Provider export must be non-empty and no larger than 5 MiB.")
        try:
            return json.loads(document.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Provider export must be valid UTF-8 JSON.") from None
    if isinstance(document, str):
        encoded = document.encode("utf-8")
        if not encoded or len(encoded) > MAX_EXPORT_BYTES:
            raise ValueError("Provider export must be non-empty and no larger than 5 MiB.")
        try:
            return json.loads(document)
        except json.JSONDecodeError:
            raise ValueError("Provider export must be valid JSON.") from None
    if isinstance(document, dict):
        try:
            encoded = json.dumps(document, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError("Provider export must contain JSON-compatible values.") from None
        if len(encoded) > MAX_EXPORT_BYTES:
            raise ValueError("Provider export exceeds the 5 MiB limit.")
        return document
    raise ValueError("Provider export must be bytes, JSON text or an object.")


def _identity(value):
    raw = str(value or "").strip()
    return "identity-" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16] if raw else ""


def _event_id(provider, index, action, identity, timestamp):
    raw = f"{provider}:{index}:{action}:{identity}:{timestamp}"
    return provider + "-" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:24]


def _timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return ""
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return ""


def _ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (TypeError, ValueError):
        return None


class ProviderAuditExportAdapter:
    """Parse bounded provider exports into the common advisory telemetry contract."""

    @classmethod
    def parse_aws_cloudtrail(cls, document):
        payload = _load_document(document)
        records = payload.get("Records") if isinstance(payload, dict) else None
        if not isinstance(records, list):
            raise ValueError("AWS CloudTrail export must contain a Records array.")
        events, rejected = [], 0
        for index, record in enumerate(records[:MAX_RECORDS]):
            if len(events) >= MAX_EVENTS:
                rejected += 1
                continue
            if not isinstance(record, dict):
                rejected += 1
                continue
            name = str(record.get("eventName") or "").strip()
            source = str(record.get("eventSource") or "").strip().lower()
            identity_obj = record.get("userIdentity", {})
            identity_value = ""
            if isinstance(identity_obj, dict):
                identity_value = identity_obj.get("arn") or identity_obj.get("principalId") or identity_obj.get("userName") or ""
            identity_ref = _identity(identity_value)
            observed = _timestamp(record.get("eventTime"))
            if not observed:
                rejected += 1
                continue
            ip_value = _ip(record.get("sourceIPAddress"))
            event_type = ""
            action = ""
            if name.lower() == "consolelogin":
                response = record.get("responseElements", {})
                status = response.get("ConsoleLogin") if isinstance(response, dict) else None
                if status not in {"Success", "Failure"}:
                    rejected += 1
                    continue
                event_type = "authentication"
                action = "login"
                outcome = "success" if status == "Success" else "failure"
            elif source == "iam.amazonaws.com" and name.lower() in AWS_PRIVILEGE_EVENTS:
                event_type, action = "cloud_audit", "privilege_escalated"
            elif source == "s3.amazonaws.com" and name.lower() in AWS_POLICY_EVENTS:
                event_type, action = "cloud_audit", "access_policy_changed"
            else:
                continue

            stable_source_id = record.get("eventID") or record.get("eventId")
            if not isinstance(stable_source_id, str) or not stable_source_id.strip():
                stable_source_id = hashlib.sha256(
                    json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
            events.append({
                "event_id": _event_id("aws", stable_source_id, name, identity_ref, observed),
                "event_type": event_type,
                "observed_at": observed,
                "host_id": "aws-cloudtrail-export",
                "source": "cloud_audit",
                "source_type": "cloud",
                "parse_quality": 90,
                "identity_ref": identity_ref,
                "source_ip": ip_value,
                **({"outcome": outcome, "remote": True, "action": action}
                   if event_type == "authentication" else {"action": action}),
            })
        return {
            "events": events, "accepted": len(events), "rejected": rejected,
            "provider": "aws_cloudtrail", "source_format": "cloudtrail-json",
            "api_calls_performed": False, "credentials_used": False,
            "raw_records_retained": False, "authority": "advisory_only",
        }

    @classmethod
    def parse_entra_signins(cls, document):
        payload = _load_document(document)
        records = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(records, list):
            raise ValueError("Microsoft Entra sign-in export must contain a value array.")
        events, rejected = [], 0
        for index, record in enumerate(records[:MAX_RECORDS]):
            if len(events) >= MAX_EVENTS:
                rejected += 1
                continue
            if not isinstance(record, dict):
                rejected += 1
                continue
            status = record.get("status", {})
            error_code = status.get("errorCode") if isinstance(status, dict) else None
            if isinstance(error_code, bool) or not isinstance(error_code, int):
                rejected += 1
                continue
            observed = _timestamp(record.get("createdDateTime"))
            if not observed:
                rejected += 1
                continue
            identity_value = record.get("userId") or record.get("userPrincipalName") or ""
            identity_ref = _identity(identity_value)
            ip_value = _ip(record.get("ipAddress"))
            outcome = "success" if error_code == 0 else "failure"
            events.append({
                "event_id": _event_id("entra-signin", index, str(error_code), identity_ref, observed),
                "event_type": "authentication",
                "observed_at": observed,
                "host_id": "entra-signin-export",
                "source": "identity_provider",
                "source_type": "identity",
                "parse_quality": 90,
                "identity_ref": identity_ref,
                "source_ip": ip_value,
                "outcome": outcome,
                "remote": True,
                "action": "login",
            })
        return {
            "events": events, "accepted": len(events), "rejected": rejected,
            "provider": "microsoft_entra", "source_format": "graph-signins-json",
            "api_calls_performed": False, "credentials_used": False,
            "raw_records_retained": False, "authority": "advisory_only",
        }

    @classmethod
    def parse_entra_audit(cls, document):
        payload = _load_document(document)
        records = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(records, list):
            raise ValueError("Microsoft Entra audit export must contain a value array.")
        events, rejected = [], 0
        for index, record in enumerate(records[:MAX_RECORDS]):
            if len(events) >= MAX_EVENTS:
                rejected += 1
                continue
            if not isinstance(record, dict):
                rejected += 1
                continue
            activity = str(record.get("activityDisplayName") or "").strip().lower()
            if activity in ENTRA_ROLE_EVENTS:
                action = "role_granted"
            elif activity in ENTRA_POLICY_EVENTS:
                action = "access_policy_changed"
            else:
                continue
            observed = _timestamp(record.get("activityDateTime"))
            if not observed:
                rejected += 1
                continue
            initiated = record.get("initiatedBy", {})
            user = initiated.get("user", {}) if isinstance(initiated, dict) else {}
            identity_value = user.get("id") or user.get("userPrincipalName") if isinstance(user, dict) else ""
            identity_ref = _identity(identity_value)
            result = str(record.get("result") or "").lower()
            if result and result not in {"success", "succeeded"}:
                rejected += 1
                continue
            events.append({
                "event_id": _event_id("entra-audit", index, activity, identity_ref, observed),
                "event_type": "cloud_audit",
                "observed_at": observed,
                "host_id": "entra-audit-export",
                "source": "cloud_audit",
                "source_type": "cloud",
                "parse_quality": 90,
                "identity_ref": identity_ref,
                "action": action,
            })
        return {
            "events": events, "accepted": len(events), "rejected": rejected,
            "provider": "microsoft_entra", "source_format": "graph-audit-json",
            "api_calls_performed": False, "credentials_used": False,
            "raw_records_retained": False, "authority": "advisory_only",
        }
