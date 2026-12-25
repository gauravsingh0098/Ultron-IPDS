"""Deterministic offline regression fixtures for ULTRON behavioural detections.

Fixtures contain synthetic metadata only. They never contact targets, scan hosts,
execute samples, deploy rules, or authorize response actions.
"""
from __future__ import annotations

from .detection_intelligence import DetectionIntelligence

SUITE_ID = "ultron-behaviour-regression-v3"

# Only mappings marked analyst_reviewed have an explicit ATT&CK source and rationale.
# Suggested mappings remain unverified and must not be presented as confirmed coverage.
COVERAGE = {
    "ULTRON.IDENTITY.PASSWORD_SPRAY": {
        "domain": "Credential Access",
        "techniques": ["T1110.003"],
        "mapping_status": "analyst_reviewed",
        "technique_names": ["Password Spraying"],
        "mapping_rationale": "Repeated authentication failures across multiple identities match the ATT&CK password-spraying behaviour; this remains a behavioural heuristic, not proof of an adversary action.",
        "source_url": "https://attack.mitre.org/techniques/T1110/003/",
        "reviewed_on": "2026-12-25",
    },
    "ULTRON.LATERAL.REMOTE_ADMIN_ACTIVITY": {
        "domain": "Lateral Movement",
        "techniques": ["T1021"],
        "mapping_status": "analyst_reviewed",
        "technique_names": ["Remote Services"],
        "mapping_rationale": "The rule correlates remote administrative network activity with a subsequent remote logon; the parent technique is used because the normalized port metadata does not reliably identify one remote-service sub-technique.",
        "source_url": "https://attack.mitre.org/techniques/T1021/",
        "reviewed_on": "2026-12-25",
    },
    "ULTRON.RANSOMWARE.FILE_ACTIVITY_BURST": {
        "domain": "Impact",
        "techniques": ["T1486"],
        "mapping_status": "suggested_unverified",
    },
    "ULTRON.EXFIL.LARGE_EGRESS_NEW_DESTINATION": {
        "domain": "Exfiltration",
        "techniques": ["T1041"],
        "mapping_status": "suggested_unverified",
    },
    "ULTRON.BEHAVIOR.NETWORK_EGRESS_BASELINE": {
        "domain": "Exfiltration",
        "techniques": ["T1041"],
        "mapping_status": "suggested_unverified",
    },
    "ULTRON.PROCESS.OFFICE_SPAWNED_SCRIPT": {
        "domain": "Execution",
        "techniques": ["T1059"],
        "mapping_status": "analyst_reviewed",
        "technique_names": ["Command and Scripting Interpreter"],
        "mapping_rationale": "Office-to-interpreter process relationships align broadly with command/scripting execution, but the detector groups multiple interpreters and does not support a single sub-technique attribution.",
        "source_url": "https://attack.mitre.org/techniques/T1059/",
        "reviewed_on": "2026-12-25",
    },
    "ULTRON.CLOUD.SENSITIVE_AUDIT_ACTION": {
        "domain": "Privilege Escalation",
        "techniques": ["T1098.003"],
        "mapping_status": "suggested_unverified",
    },
    "ULTRON.INSIDER.SENSITIVE_DATA_ACCESS_BURST": {
        "domain": "Collection",
        "techniques": [],
        "mapping_status": "no_specific_mapping_assigned",
    },
    "ULTRON.VULN.EXPOSURE_PRIORITIZATION": {
        "domain": "Vulnerability Management",
        "techniques": [],
        "mapping_status": "not_an_attack_technique",
    },
    "ULTRON.POSTURE.RISK_REGRESSION": {
        "domain": "Defensive Posture",
        "techniques": [],
        "mapping_status": "not_an_attack_technique",
    },
    "ULTRON.SURICATA.EVE_ALERT": {
        "domain": "Network Monitoring",
        "techniques": [],
        "mapping_status": "no_specific_mapping_assigned",
    },
    "ULTRON.PERSISTENCE.SERVICE_CREATED": {
        "domain": "Persistence",
        "techniques": ["T1543.003"],
        "mapping_status": "suggested_unverified",
    },
}


def _event(event_id: str, event_type: str, **fields) -> dict:
    return {
        "event_id": event_id,
        "event_type": event_type,
        "host_id": "fixture-host",
        "observed_at": "2026-12-24T10:00:00Z",
        "source": "operator",
        "source_type": "operator",
        "parse_quality": 100,
        **fields,
    }


def build_standard_regression_scenarios() -> list[dict]:
    """Return paired positive/negative scenarios for each behavioural rule."""
    scenarios = []

    scenarios.append({
        "name": "password_spray_positive",
        "expected_rules": ["ULTRON.IDENTITY.PASSWORD_SPRAY"],
        "events": [
            _event(f"spray-pos-{i}", "authentication",
                   source_ip="203.0.113.10", identity_ref=f"user-{i}",
                   outcome="failure")
            for i in range(5)
        ],
    })
    scenarios.append({
        "name": "password_spray_negative",
        "expected_rules": [],
        "events": [
            _event(f"spray-neg-{i}", "authentication",
                   source_ip="203.0.113.11", identity_ref="one-user",
                   outcome="failure")
            for i in range(4)
        ],
    })

    scenarios.append({
        "name": "lateral_positive",
        "expected_rules": ["ULTRON.LATERAL.REMOTE_ADMIN_ACTIVITY"],
        "events": [
            _event("lateral-net", "network", source_ip="203.0.113.20",
                   destination_ip="192.0.2.20", destination_port=445,
                   bytes_out=100, protocol="tcp"),
            _event("lateral-auth", "authentication",
                   source_ip="203.0.113.20", identity_ref="remote-user",
                   outcome="success", remote=True, action="remote_logon"),
        ],
    })
    scenarios.append({
        "name": "lateral_negative",
        "expected_rules": [],
        "events": [
            _event("lateral-neg-net", "network", source_ip="203.0.113.21",
                   destination_ip="192.0.2.21", destination_port=445,
                   bytes_out=100, protocol="tcp"),
        ],
    })

    scenarios.append({
        "name": "ransomware_positive",
        "expected_rules": ["ULTRON.RANSOMWARE.FILE_ACTIVITY_BURST"],
        "events": [
            _event(f"ransom-pos-{i}", "file", operation="rename", file_count=10)
            for i in range(5)
        ],
    })
    scenarios.append({
        "name": "ransomware_negative",
        "expected_rules": [],
        "events": [
            _event(f"ransom-neg-{i}", "file", operation="rename", file_count=10)
            for i in range(4)
        ],
    })

    scenarios.append({
        "name": "large_egress_positive",
        "expected_rules": ["ULTRON.EXFIL.LARGE_EGRESS_NEW_DESTINATION"],
        "events": [
            _event("egress-pos", "network", destination_ip="203.0.113.30",
                   destination_port=443, protocol="tcp", bytes_out=12_000_000)
        ],
    })
    scenarios.append({
        "name": "large_egress_negative",
        "expected_rules": [],
        "events": [
            _event("egress-neg", "network", destination_ip="203.0.113.31",
                   destination_port=443, protocol="tcp", bytes_out=9_000_000)
        ],
    })

    scenarios.append({
        "name": "egress_baseline_positive",
        "expected_rules": ["ULTRON.BEHAVIOR.NETWORK_EGRESS_BASELINE"],
        "events": [
            *[
                _event(f"baseline-pos-{i}", "network",
                       destination_ip=f"203.0.113.{40+i}",
                       destination_port=443, protocol="tcp", bytes_out=1000)
                for i in range(5)
            ],
            _event("baseline-pos-spike", "network",
                   destination_ip="203.0.113.49", destination_port=443,
                   protocol="tcp", bytes_out=5_000_001),
        ],
    })
    scenarios.append({
        "name": "egress_baseline_negative",
        "expected_rules": [],
        "events": [
            *[
                _event(f"baseline-neg-{i}", "network",
                       destination_ip=f"203.0.113.{50+i}",
                       destination_port=443, protocol="tcp", bytes_out=1000)
                for i in range(5)
            ],
            _event("baseline-neg-normal", "network",
                   destination_ip="203.0.113.59", destination_port=443,
                   protocol="tcp", bytes_out=4_000_000),
        ],
    })

    scenarios.append({
        "name": "office_script_positive",
        "expected_rules": ["ULTRON.PROCESS.OFFICE_SPAWNED_SCRIPT"],
        "events": [
            _event("office-pos", "process", parent_process="winword.exe",
                   process_name="powershell.exe", action="process_start")
        ],
    })
    scenarios.append({
        "name": "office_script_negative",
        "expected_rules": [],
        "events": [
            _event("office-neg", "process", parent_process="explorer.exe",
                   process_name="powershell.exe", action="process_start")
        ],
    })

    scenarios.append({
        "name": "cloud_sensitive_positive",
        "expected_rules": ["ULTRON.CLOUD.SENSITIVE_AUDIT_ACTION"],
        "events": [
            _event("cloud-pos", "cloud_audit", action="role_granted",
                   source="cloud_audit", source_type="cloud")
        ],
    })
    scenarios.append({
        "name": "cloud_sensitive_negative",
        "expected_rules": [],
        "events": [
            _event("cloud-neg", "cloud_audit", action="other",
                   source="cloud_audit", source_type="cloud")
        ],
    })

    scenarios.append({
        "name": "insider_access_positive",
        "expected_rules": ["ULTRON.INSIDER.SENSITIVE_DATA_ACCESS_BURST"],
        "events": [
            _event(f"insider-pos-{i}", "data_access",
                   identity_ref="fixture-actor", access_type="download",
                   resource_class="restricted", bytes_read=1000,
                   record_count=100, source="identity_provider",
                   source_type="identity")
            for i in range(10)
        ],
    })
    scenarios.append({
        "name": "insider_access_negative",
        "expected_rules": [],
        "events": [
            _event(f"insider-neg-{i}", "data_access",
                   identity_ref="fixture-actor", access_type="download",
                   resource_class="restricted", bytes_read=1000,
                   record_count=100, source="identity_provider",
                   source_type="identity")
            for i in range(5)
        ],
    })

    scenarios.append({
        "name": "vulnerability_positive",
        "expected_rules": ["ULTRON.VULN.EXPOSURE_PRIORITIZATION"],
        "events": [
            _event("vuln-pos", "vulnerability", cve="CVE-2026-12345",
                   cvss=9.8, asset_criticality="critical",
                   internet_exposed=True, known_exploited=True,
                   source="vulnerability_feed", source_type="vulnerability")
        ],
    })
    scenarios.append({
        "name": "vulnerability_negative",
        "expected_rules": [],
        "events": [
            _event("vuln-neg", "vulnerability", cve="CVE-2026-12346",
                   cvss=1.0, asset_criticality="low",
                   internet_exposed=False, known_exploited=False,
                   source="vulnerability_feed", source_type="vulnerability")
        ],
    })

    scenarios.append({
        "name": "posture_regression_positive",
        "expected_rules": ["ULTRON.POSTURE.RISK_REGRESSION"],
        "events": [
            *[
                _event(f"posture-pos-{i}", "posture", posture_score=90-i,
                       failed_controls=1, asset_ref="fixture-asset")
                for i in range(3)
            ],
            _event("posture-pos-drop", "posture", posture_score=65,
                   failed_controls=10, asset_ref="fixture-asset"),
        ],
    })
    scenarios.append({
        "name": "posture_regression_negative",
        "expected_rules": [],
        "events": [
            *[
                _event(f"posture-neg-{i}", "posture", posture_score=90-i,
                       failed_controls=1, asset_ref="fixture-asset")
                for i in range(3)
            ],
            _event("posture-neg-stable", "posture", posture_score=80,
                   failed_controls=2, asset_ref="fixture-asset"),
        ],
    })

    scenarios.append({
        "name": "suricata_eve_alert_positive",
        "expected_rules": ["ULTRON.SURICATA.EVE_ALERT"],
        "events": [
            _event("suricata-alert-pos", "network",
                   source_ip="203.0.113.70", destination_ip="198.51.100.70",
                   destination_port=443, protocol="https",
                   alert_signature_id=2018358, alert_severity=1,
                   source="suricata_eve", source_type="network"),
        ],
    })
    scenarios.append({
        "name": "suricata_eve_alert_negative",
        "expected_rules": [],
        "events": [
            _event("suricata-alert-neg", "network",
                   source_ip="203.0.113.71", destination_ip="198.51.100.71",
                   destination_port=443, protocol="https",
                   source="ipds_network", source_type="network"),
        ],
    })

    scenarios.append({
        "name": "service_created_positive",
        "expected_rules": ["ULTRON.PERSISTENCE.SERVICE_CREATED"],
        "events": [
            _event("service-created-pos", "process", process_name="service",
                   action="service_created", source="windows_security_log",
                   source_type="endpoint"),
        ],
    })
    scenarios.append({
        "name": "service_created_negative",
        "expected_rules": [],
        "events": [
            _event("service-created-neg", "process", process_name="powershell.exe",
                   action="process_start", source="windows_security_log",
                   source_type="endpoint"),
        ],
    })
    return scenarios


def run_standard_regression_suite() -> dict:
    """Run paired synthetic fixtures and return explicitly non-production metrics."""
    report = DetectionIntelligence.evaluate_labeled_scenarios(
        build_standard_regression_scenarios()
    )
    return {
        **report,
        "suite_id": SUITE_ID,
        "coverage": COVERAGE,
        "execution": {
            "synthetic_metadata_only": True,
            "live_targets_contacted": False,
            "scans_performed": False,
            "samples_executed": False,
            "response_actions_performed": False,
            "deployment_performed": False,
        },
    }
