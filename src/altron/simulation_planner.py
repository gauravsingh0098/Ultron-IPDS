"""Offline-only lab simulation schedule and regression gate planner.

This module creates auditable plans tied to explicit private/test lab scopes.
It does not resolve targets, open sockets, run attack tools, execute samples or
perform any scheduled action against a host.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from .detection_regression import (
    COVERAGE,
    SUITE_ID,
    build_standard_regression_scenarios,
    run_standard_regression_suite,
)

MAX_TARGETS = 50
MAX_TESTS = 20
MAX_SCHEDULE_DAYS = 30
MAX_DURATION_MINUTES = 60
RFC1918 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
ULA = ipaddress.ip_network("fc00::/7")


def _aware(value: Any, field: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError(f"{field} must be a timezone-aware datetime.")
    return value.astimezone(timezone.utc)


def _target(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 253:
        raise ValueError("Lab targets must be bounded IP addresses or .test hostnames.")
    value = value.strip().lower()
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if value == "localhost" or (
            value.endswith(".test")
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.test", value)
        ):
            return value
        raise ValueError("Only RFC1918/ULA/loopback IPs and .test hostnames are allowed.") from None
    allowed = address.is_loopback or any(address in network for network in RFC1918)
    if address.version == 6 and address in ULA:
        allowed = True
    if not allowed:
        raise ValueError("Public, link-local and reserved IP targets are not accepted.")
    return str(address)


class LabSimulationPlanner:
    """Build a schedule of offline fixture checks associated with an authorized lab scope."""

    def __init__(self, *, clock: Callable[[], datetime] | None = None):
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._scenarios = {
            scenario["name"]: scenario for scenario in build_standard_regression_scenarios()
        }
        self._scopes = {}
        self._plans = {}

    def create_scope(self, *, scope_id: str, targets: list[str],
                     authorization_reference: str, authorized_by: str,
                     expires_at: datetime, max_tests: int = MAX_TESTS) -> dict:
        now = _aware(self.clock(), "clock")
        scope_id = str(scope_id or "").strip()
        authorization_reference = str(authorization_reference or "").strip()
        authorized_by = str(authorized_by or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9._:-]{3,80}", scope_id):
            raise ValueError("scope_id must be a bounded ticket or lab identifier.")
        if not re.fullmatch(r"[A-Za-z0-9._:/-]{3,100}", authorization_reference):
            raise ValueError("authorization_reference must be a bounded ticket reference.")
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,80}", authorized_by):
            raise ValueError("authorized_by must be a bounded operator label.")
        if not isinstance(targets, list) or not 1 <= len(targets) <= MAX_TARGETS:
            raise ValueError("Scope must contain between 1 and 50 explicit targets.")
        normalized = [_target(value) for value in targets]
        if len(set(normalized)) != len(normalized):
            raise ValueError("Scope targets must be unique.")
        expiry = _aware(expires_at, "expires_at")
        if expiry <= now or expiry > now + timedelta(days=MAX_SCHEDULE_DAYS):
            raise ValueError("Scope expiry must be in the next 30 days.")
        if isinstance(max_tests, bool) or not isinstance(max_tests, int) or not 1 <= max_tests <= MAX_TESTS:
            raise ValueError("max_tests must be between 1 and 20.")
        scope = {
            "scope_id": scope_id,
            "targets": normalized,
            "authorization_reference": authorization_reference,
            "authorized_by": authorized_by,
            "created_at": now.isoformat(),
            "expires_at": expiry.isoformat(),
            "max_tests": max_tests,
            "scope_enforced": True,
            "network_actions_permitted": False,
        }
        self._scopes[scope_id] = copy.deepcopy(scope)
        return scope

    def revoke_scope(self, scope_id: str) -> bool:
        """Invalidate a scope and all plans issued from it."""
        return self._scopes.pop(str(scope_id), None) is not None

    def create_plan(self, scope: dict, *, target: str, scenario_ids: list[str],
                    scheduled_at: datetime, duration_minutes: int = 15) -> dict:
        now = _aware(self.clock(), "clock")
        if not isinstance(scope, dict) or not scope.get("scope_enforced"):
            raise ValueError("A validated explicit lab scope is required.")
        issued_scope = self._scopes.get(scope.get("scope_id"))
        if issued_scope is None or scope != issued_scope:
            raise ValueError("Scope must be issued by this planner and must not be modified.")
        expiry = _aware(datetime.fromisoformat(scope["expires_at"]), "scope expiry")
        if now >= expiry:
            raise ValueError("Lab authorization scope has expired.")
        normalized_target = _target(target)
        if normalized_target not in scope.get("targets", []):
            raise ValueError("Target is not present in the authorized lab scope.")
        if not isinstance(scenario_ids, list) or not 1 <= len(scenario_ids) <= min(
            MAX_TESTS, int(scope.get("max_tests", 0))
        ):
            raise ValueError("Plan scenario count exceeds the authorized test limit.")
        if len(set(scenario_ids)) != len(scenario_ids):
            raise ValueError("Scenario IDs must be unique.")
        if any(scenario not in self._scenarios for scenario in scenario_ids):
            raise ValueError("Plan contains an unknown offline regression scenario.")
        start = _aware(scheduled_at, "scheduled_at")
        if start < now + timedelta(minutes=1) or start > expiry:
            raise ValueError("Schedule must be at least one minute ahead and before scope expiry.")
        if (isinstance(duration_minutes, bool) or not isinstance(duration_minutes, int)
                or not 1 <= duration_minutes <= MAX_DURATION_MINUTES):
            raise ValueError("duration_minutes must be between 1 and 60.")
        if start + timedelta(minutes=duration_minutes) > expiry:
            raise ValueError("Scheduled duration must finish before lab authorization expires.")
        rules = sorted({
            rule_id
            for scenario_id in scenario_ids
            for rule_id in self._scenarios[scenario_id]["expected_rules"]
        })
        coverage = {
            rule_id: {
                "techniques": list(COVERAGE[rule_id]["techniques"]),
                "mapping_status": COVERAGE[rule_id]["mapping_status"],
                "source_url": COVERAGE[rule_id].get("source_url", ""),
            }
            for rule_id in rules
        }
        plan = {
            "plan_id": str(uuid.uuid4()),
            "scope_id": scope["scope_id"],
            "scope_digest": hashlib.sha256(
                json.dumps(scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "authorization_reference": scope["authorization_reference"],
            "target_ref": normalized_target,
            "scenario_ids": list(scenario_ids),
            "expected_rule_ids": rules,
            "mitre_coverage": coverage,
            "suite_id": SUITE_ID,
            "scheduled_at": start.isoformat(),
            "scope_expires_at": expiry.isoformat(),
            "duration_minutes": duration_minutes,
            "execution_mode": "offline_fixture_only",
            "execution_supported": False,
            "live_target_contacted": False,
            "network_actions_performed": False,
            "response_actions_performed": False,
            "deployment_performed": False,
        }
        self._plans[plan["plan_id"]] = copy.deepcopy(plan)
        return plan

    def run_offline_regression_gate(self, plan: dict) -> dict:
        now = _aware(self.clock(), "clock")
        if not isinstance(plan, dict) or plan.get("execution_mode") != "offline_fixture_only":
            raise ValueError("Only offline fixture plans can be evaluated.")
        issued_plan = self._plans.get(plan.get("plan_id"))
        if issued_plan is None or plan != issued_plan:
            raise ValueError("Plan must be issued by this planner and must not be modified.")
        current_scope = self._scopes.get(plan.get("scope_id"))
        if current_scope is None:
            raise ValueError("Lab authorization scope has been revoked.")
        current_digest = hashlib.sha256(
            json.dumps(current_scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if current_digest != plan.get("scope_digest"):
            raise ValueError("Lab authorization scope changed after plan creation.")
        scheduled = _aware(datetime.fromisoformat(plan["scheduled_at"]), "scheduled_at")
        expiry = _aware(datetime.fromisoformat(plan["scope_expires_at"]), "scope expiry")
        if now < scheduled:
            raise ValueError("The plan's scheduled time has not arrived.")
        if now >= scheduled + timedelta(minutes=plan["duration_minutes"]):
            raise ValueError("The scheduled plan window has expired.")
        if now >= expiry:
            raise ValueError("Lab authorization scope has expired.")
        if plan.get("suite_id") != SUITE_ID:
            raise ValueError("Regression suite identifier does not match.")
        report = run_standard_regression_suite()
        metrics = report.get("rule_metrics", {})
        passed = (
            len(metrics) == len(COVERAGE)
            and report.get("scenario_count") == 24
            and report.get("scope") == "labelled_fixture_scenarios_only"
            and all(
                item.get("true_positive") == 1
                and item.get("true_negative") == 23
                and item.get("false_positive") == 0
                and item.get("false_negative") == 0
                for item in metrics.values()
            )
        )
        return {
            "plan_id": plan.get("plan_id", ""),
            "passed": passed,
            "suite_id": SUITE_ID,
            "scenario_count": report.get("scenario_count", 0),
            "rule_count": len(metrics),
            "scope_reference": plan.get("authorization_reference", ""),
            "execution_mode": "offline_fixture_only",
            "live_target_contacted": False,
            "network_actions_performed": False,
            "response_actions_performed": False,
            "deployment_performed": False,
        }
