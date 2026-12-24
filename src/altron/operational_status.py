"""Truthful operational-readiness snapshots for the ULTRON SOC workbench."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _count(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return max(0, min(100000, int(value)))
    except (TypeError, ValueError, OverflowError):
        return 0


def _component(component_id: str, label: str, available: bool,
               state: str, detail: str) -> dict:
    return {
        "id": component_id,
        "label": label,
        "available": bool(available),
        "state": str(state)[:24],
        "detail": str(detail)[:240],
    }


def build_operational_readiness(
    *,
    ultron_enabled: bool,
    automation_level: str,
    capture_available: bool,
    capture_running: bool,
    geoip_city_available: bool,
    geoip_asn_available: bool,
    endpoint_adapter: dict | None,
    endpoint_monitoring: dict | None,
    incident_store_available: bool,
    evidence_vault_available: bool,
    detection_engineering_available: bool,
    rule_deployment_available: bool,
    rule_deployment: dict | None,
    pending_approvals: int,
    observed_at: str | None = None,
) -> dict:
    """Build a bounded status snapshot from already-observed backend services."""
    endpoint_adapter = endpoint_adapter if isinstance(endpoint_adapter, dict) else {}
    endpoint_monitoring = endpoint_monitoring if isinstance(endpoint_monitoring, dict) else {}
    rule_deployment = rule_deployment if isinstance(rule_deployment, dict) else {}
    pending = _count(pending_approvals)
    endpoint_available = endpoint_adapter.get("available") is True
    endpoint_running = endpoint_monitoring.get("running") is True
    deployment_enabled = rule_deployment.get("deployment_enabled") is True
    valid_mode = automation_level if automation_level in (
        "manual", "assisted", "autonomous"
    ) else "unknown"

    components = [
        _component("ultron_control_plane", "ULTRON control plane", True,
                   "enabled" if ultron_enabled else "disabled",
                   f"Automation policy: {valid_mode}."),
        _component("packet_capture", "Network packet capture", capture_available,
                   "unavailable" if not capture_available else ("active" if capture_running else "idle"),
                   "Scapy capture support is unavailable." if not capture_available else
                   ("Capture worker is running." if capture_running else
                    "Capture is idle; start it from the native application toolbar.")),
        _component("geoip_city", "GeoIP city database", geoip_city_available,
                   "loaded" if geoip_city_available else "unavailable",
                   "GeoLite2 City reader is loaded." if geoip_city_available else
                   "GeoLite2 City database is not loaded."),
        _component("geoip_asn", "GeoIP ASN database", geoip_asn_available,
                   "loaded" if geoip_asn_available else "unavailable",
                   "GeoLite2 ASN reader is loaded." if geoip_asn_available else
                   "GeoLite2 ASN database is not loaded."),
        _component("incident_store", "Incident persistence", incident_store_available,
                   "ready" if incident_store_available else "unavailable",
                   "ULTRON incident store is initialized." if incident_store_available else
                   "ULTRON incident store is unavailable."),
        _component("evidence_vault", "Evidence vault", evidence_vault_available,
                   "ready" if evidence_vault_available else "unavailable",
                   "Evidence root is present and readable." if evidence_vault_available else
                   "Evidence root is missing or unreadable."),
        _component("endpoint_adapter", "Endpoint telemetry adapter", endpoint_available,
                   "ready" if endpoint_available else "unavailable",
                   f"{endpoint_adapter.get('platform', 'unknown')} · "
                   f"{endpoint_adapter.get('mode', 'not available')}."),
        _component("endpoint_polling", "Endpoint polling worker", True,
                   "active" if endpoint_running else "idle",
                   f"Polling interval: {endpoint_monitoring.get('interval_seconds', 'unknown')} seconds; "
                   f"cycles: {_count(endpoint_monitoring.get('cycles'))}; "
                   f"failures: {_count(endpoint_monitoring.get('failures'))}."),
        _component("detection_engineering", "Detection engineering registry",
                   detection_engineering_available,
                   "ready" if detection_engineering_available else "unavailable",
                   "Versioned detection candidate registry is initialized." if detection_engineering_available else
                   "Detection engineering registry is unavailable."),
        _component("rule_deployment", "Managed rule deployment", rule_deployment_available,
                   "enabled" if deployment_enabled else "disabled",
                   "Managed deployment is enabled by operator policy." if deployment_enabled else
                   "Managed deployment is disabled by default or current policy."),
        _component("approval_queue", "Response approval queue", True,
                   "pending" if pending else "clear",
                   f"{pending} pending approval(s); disruptive actions remain approval-gated."),
    ]
    unavailable = sum(1 for item in components if not item["available"])
    active = sum(1 for item in components if item["state"] == "active")
    core_ids = {"packet_capture", "incident_store", "evidence_vault", "endpoint_adapter", "detection_engineering"}
    core_unavailable = any(not item["available"] and item["id"] in core_ids for item in components)
    health = "degraded" if core_unavailable else ("partial" if unavailable else ("active" if active else "idle"))
    return {
        "schema_version": 1,
        "observed_at": str(observed_at or datetime.now(timezone.utc).isoformat())[:64],
        "health": health,
        "ultron_enabled": bool(ultron_enabled),
        "automation_level": valid_mode,
        "summary": {
            "component_count": len(components),
            "available_count": len(components) - unavailable,
            "unavailable_count": unavailable,
            "active_count": active,
            "pending_approvals": pending,
        },
        "components": components,
        "limitations": [
            "Availability is not a measure of detection accuracy or security efficacy.",
            "Idle collectors do not imply that their data sources are healthy.",
            "Missing GeoLite2 databases disable the corresponding enrichment only.",
            "Response actions are governed separately by policy and operator approval.",
        ],
    }
