"""Offline semantic checks for candidate detection rules.

Only harmless, deterministic fixtures are used. No live interfaces, targets,
malware samples, deployment, or rule actions are permitted.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

MAX_RULE_BYTES = 64 * 1024
MAX_FIXTURE_BYTES = 256 * 1024
MAX_TIMEOUT = 20
MAX_OUTPUT = 8192


class SemanticValidationError(ValueError):
    pass


def _bounded_rule(rule: str) -> bytes:
    if not isinstance(rule, str) or not rule.strip() or "\x00" in rule:
        raise SemanticValidationError("Rule must be non-empty text without NUL bytes.")
    raw = rule.encode("utf-8")
    if len(raw) > MAX_RULE_BYTES:
        raise SemanticValidationError("Rule exceeds 64 KiB.")
    return raw


def _safe_process(argv: list[str], timeout: int = 10) -> subprocess.CompletedProcess:
    if not 1 <= timeout <= MAX_TIMEOUT:
        raise SemanticValidationError("Timeout is outside the allowed range.")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C",
           "LC_ALL": "C", "HOME": tempfile.gettempdir()}
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout, check=False,
                              shell=False, env=env, close_fds=True)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SemanticValidationError(f"Native semantic validator unavailable: {type(exc).__name__}.") from exc


def _sigma_condition(rule: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise SemanticValidationError("Sigma detection must be a mapping.")
    condition = detection.get("condition")
    if condition != "selection":
        raise SemanticValidationError("Only the exact Sigma condition 'selection' is supported.")
    selection = detection.get("selection")
    if not isinstance(selection, dict) or not selection:
        raise SemanticValidationError("Sigma selection must be a non-empty mapping.")
    if set(detection) != {"selection", "condition"}:
        raise SemanticValidationError("Additional Sigma detection blocks are unsupported.")
    return condition, selection


def _sigma_match(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    for expression, expected in selection.items():
        if not isinstance(expression, str) or not expression or len(expression) > 128:
            raise SemanticValidationError("Invalid Sigma field expression.")
        parts = expression.split("|")
        if len(parts) > 2 or not parts[0] or (len(parts) == 2 and parts[1] not in
                                               {"endswith", "startswith", "contains", "all"}):
            raise SemanticValidationError("Unsupported Sigma field modifier.")
        field, modifier = parts[0], parts[1] if len(parts) == 2 else "equals"
        if any(ch in field for ch in "*?[]") or field.startswith("|"):
            raise SemanticValidationError("Sigma field wildcards and references are unsupported.")
        actual = event.get(field)
        values = expected if isinstance(expected, list) else [expected]
        if not values or len(values) > 32:
            raise SemanticValidationError("Sigma value list is empty or too large.")
        if not all(isinstance(v, (str, int, float, bool)) for v in values):
            raise SemanticValidationError("Sigma values must be scalar.")
        if modifier == "all":
            if not isinstance(actual, str) or not all(
                isinstance(value, str) and value.casefold() in actual.casefold()
                for value in values
            ):
                return False
            continue
        if not isinstance(actual, (str, int, float, bool)):
            return False
        def one(value: Any) -> bool:
            if isinstance(actual, str) and isinstance(value, str):
                a, b = actual.casefold(), value.casefold()
                if modifier == "endswith": return a.endswith(b)
                if modifier == "startswith": return a.startswith(b)
                if modifier == "contains": return b in a
                return a == b
            return modifier == "equals" and type(actual) is type(value) and actual == value
        matched = all(one(v) for v in values) if modifier == "all" else any(one(v) for v in values)
        if not matched:
            return False
    return True


def validate_sigma_semantics(rule_text: str, positive_events: list[dict[str, Any]],
                             negative_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate a deliberately restricted Sigma subset against paired synthetic events."""
    raw = _bounded_rule(rule_text)
    if len(positive_events) > 100 or len(negative_events) > 100:
        raise SemanticValidationError("At most 100 positive and 100 negative events are allowed.")
    if not positive_events or not negative_events:
        raise SemanticValidationError("At least one positive and one negative fixture are required.")
    try:
        import yaml
        from yaml.tokens import AliasToken, AnchorToken, TagToken
        tokens = list(yaml.scan(raw.decode("utf-8")))
        if any(isinstance(token, (AliasToken, AnchorToken, TagToken)) for token in tokens):
            raise SemanticValidationError("YAML anchors, aliases and explicit tags are unsupported.")
        parsed = yaml.safe_load(raw.decode("utf-8"))
    except SemanticValidationError:
        raise
    except Exception as exc:
        raise SemanticValidationError(f"Sigma YAML parsing failed: {type(exc).__name__}.") from exc
    if not isinstance(parsed, dict):
        raise SemanticValidationError("Sigma document must be a mapping.")
    _, selection = _sigma_condition(parsed)
    if len(selection) > 32:
        raise SemanticValidationError("Sigma selection has too many fields.")
    if any(not isinstance(event, dict) or len(json.dumps(event).encode("utf-8")) > MAX_FIXTURE_BYTES
           for event in positive_events + negative_events):
        raise SemanticValidationError("Fixture event is invalid or exceeds 256 KiB.")
    positive_hits = sum(_sigma_match(selection, event) for event in positive_events)
    negative_hits = sum(_sigma_match(selection, event) for event in negative_events)
    passed = positive_hits == len(positive_events) and negative_hits == 0
    return {"valid": passed, "available": True, "engine": "sigma-restricted-evaluator",
            "validation_level": "semantic_fixture", "positive_total": len(positive_events),
            "positive_hits": positive_hits, "negative_total": len(negative_events),
            "negative_hits": negative_hits, "false_negatives": len(positive_events)-positive_hits,
            "false_positives": negative_hits, "supported_subset": "one selection mapping; exact condition 'selection'; scalar/list values; endswith/startswith/contains/all modifiers",
            "live_targets_contacted": False, "deployment_performed": False,
            "malware_sample_executed": False}


def validate_yara_semantics(rule_text: str, positive_fixture: bytes,
                            negative_fixture: bytes) -> dict[str, Any]:
    raw = _bounded_rule(rule_text)
    if not isinstance(positive_fixture, bytes) or not isinstance(negative_fixture, bytes):
        raise SemanticValidationError("YARA fixtures must be bytes.")
    if max(len(positive_fixture), len(negative_fixture)) > MAX_FIXTURE_BYTES:
        raise SemanticValidationError("YARA fixture exceeds 256 KiB.")
    if re.search(rb"(?im)^\s*(?:include|import)\b", raw):
        raise SemanticValidationError("YARA include/import directives are prohibited.")
    if os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") != "1":
        return {"valid": False, "available": False, "engine": "yara",
                "error": "Semantic validation requires an explicitly disposable worker.",
                "deployment_performed": False, "live_targets_contacted": False,
                "malware_sample_executed": False}
    binary = shutil.which("yara")
    if not binary:
        return {"valid": False, "available": False, "engine": "yara",
                "error": "YARA scanner is not installed.", "deployment_performed": False}
    with tempfile.TemporaryDirectory(prefix="ultron-yara-semantic-") as temp:
        root = Path(temp)
        rule_path, pos_path, neg_path = root/"candidate.yar", root/"positive.bin", root/"negative.bin"
        rule_path.write_bytes(raw); pos_path.write_bytes(positive_fixture); neg_path.write_bytes(negative_fixture)
        positive_result = _safe_process([binary, "-w", str(rule_path), str(pos_path)])
        negative_result = _safe_process([binary, "-w", str(rule_path), str(neg_path)])
        positive_output = positive_result.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
        negative_output = negative_result.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
        pos_hit = any(str(pos_path) in line for line in positive_output.splitlines())
        neg_hit = any(str(neg_path) in line for line in negative_output.splitlines())
        passed = positive_result.returncode == 0 and negative_result.returncode == 0 and pos_hit and not neg_hit
        return {"valid": passed, "available": True, "engine": "yara",
                "validation_level": "semantic_fixture", "positive_hit": pos_hit,
                "negative_hit": neg_hit, "returncode": max(positive_result.returncode, negative_result.returncode),
                "output": (positive_output + "\n" + negative_output)[:MAX_OUTPUT], "live_targets_contacted": False,
                "deployment_performed": False, "malware_sample_executed": False}


def validate_suricata_semantics(rule_text: str, positive_pcap: bytes,
                                negative_pcap: bytes, config_path: str | None = None) -> dict[str, Any]:
    raw = _bounded_rule(rule_text)
    if not isinstance(positive_pcap, bytes) or not isinstance(negative_pcap, bytes):
        raise SemanticValidationError("Suricata fixtures must be PCAP bytes.")
    if max(len(positive_pcap), len(negative_pcap)) > MAX_FIXTURE_BYTES:
        raise SemanticValidationError("PCAP fixture exceeds 256 KiB.")
    stripped_rule = raw.strip()
    if b"\n" in stripped_rule or not stripped_rule.lower().startswith(b"alert "):
        raise SemanticValidationError("Only one single-line Suricata alert rule is accepted.")
    if re.search(rb"\b(?:filestore|lua|dataset|replace)\b", stripped_rule, re.I):
        raise SemanticValidationError("Suricata rules with file, Lua, dataset or replace side effects are unsupported.")
    sid_match = re.search(rb"\bsid\s*:\s*(\d+)\s*;", raw)
    if not sid_match:
        raise SemanticValidationError("Suricata candidate must contain a SID.")
    sid = int(sid_match.group(1))
    if not 1 <= sid <= 9999999:
        raise SemanticValidationError("Suricata SID is outside the allowed range.")

    if not os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") == "1":
        return {"valid": False, "available": False, "engine": "suricata",
                "error": "Semantic validation requires an explicitly disposable worker.",
                "deployment_performed": False}
    binary = shutil.which("suricata")
    config = Path(config_path or os.environ.get("SURICATA_CONFIG", "/etc/suricata/suricata.yaml")).expanduser()
    try:
        config = config.resolve(strict=True)
        config_ok = config.is_file() and config.stat().st_size <= 2 * 1024 * 1024
    except OSError:
        config_ok = False
    if not binary or not config_ok:
        return {"valid": False, "available": False, "engine": "suricata",
                "error": "Suricata binary or trusted config is unavailable.",
                "deployment_performed": False}
    with tempfile.TemporaryDirectory(prefix="ultron-suricata-semantic-") as temp:
        root = Path(temp)
        rule_path = root/"candidate.rules"
        rule_path.write_bytes(raw + b"\n")
        def run_capture(label: str, pcap: bytes) -> tuple[bool, str]:
            capture = root/f"{label}.pcap"
            logdir = root/f"logs-{label}"
            logdir.mkdir()
            capture.write_bytes(pcap)
            proc = _safe_process([binary, "-c", str(config), "-S", str(rule_path),
                                  "-r", str(capture), "-l", str(logdir)], timeout=MAX_TIMEOUT)
            eve = logdir/"eve.json"
            hits = False
            if eve.is_file() and eve.stat().st_size <= MAX_FIXTURE_BYTES:
                for line in eve.read_text("utf-8", errors="replace").splitlines()[:500]:
                    try:
                        event = json.loads(line)
                        if event.get("event_type") == "alert" and event.get("alert", {}).get("signature_id") == sid:
                            hits = True
                    except (ValueError, AttributeError):
                        continue
            return proc.returncode == 0 and hits, proc.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
        pos_hit, pos_output = run_capture("positive", positive_pcap)
        neg_hit, neg_output = run_capture("negative", negative_pcap)
        return {"valid": pos_hit and not neg_hit, "available": True, "engine": "suricata",
                "validation_level": "semantic_fixture", "positive_hit": pos_hit,
                "negative_hit": neg_hit, "output": (pos_output + "\n" + neg_output)[:MAX_OUTPUT],
                "offline_pcap_replay_only": True, "live_interface_used": False,
                "live_targets_contacted": False, "deployment_performed": False,
                "malware_sample_executed": False}
