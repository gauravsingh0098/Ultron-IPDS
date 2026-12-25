"""Offline semantic checks for candidate detection rules.

Only harmless, deterministic fixtures are used. No live interfaces, targets,
malware samples, deployment, or rule actions are permitted.
"""
from __future__ import annotations

import ipaddress
import json
import math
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


def _sigma_condition(rule: dict[str, Any]) -> tuple[Any, dict[str, dict[str, Any]]]:
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise SemanticValidationError("Sigma detection must be a mapping.")
    condition = detection.get("condition")
    selectors = {key: value for key, value in detection.items() if key != "condition"}
    if not isinstance(condition, str) or not condition.strip() or len(condition) > 256:
        raise SemanticValidationError("Sigma condition must be bounded text.")
    if not selectors or len(selectors) > 16:
        raise SemanticValidationError("Sigma requires between 1 and 16 selector mappings.")
    for name, selector in selectors.items():
        if (not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)
                or name.casefold() in {"and", "or", "not", "all", "of", "them"}):
            raise SemanticValidationError("Invalid Sigma selector name.")
        if not isinstance(selector, dict) or not selector:
            raise SemanticValidationError("Sigma selectors must be non-empty mappings.")

    tokens = []
    position = 0
    while position < len(condition):
        if not condition[position:].strip():
            break
        match = re.match(r"\s*(\(|\)|\d+|[A-Za-z_][A-Za-z0-9_]*\*?)", condition[position:])
        if not match:
            raise SemanticValidationError("Unsupported Sigma condition syntax.")
        tokens.append(match.group(1))
        position += match.end()
        if len(tokens) > 128:
            raise SemanticValidationError("Sigma condition contains too many tokens.")

    cursor = 0

    def peek():
        return tokens[cursor].casefold() if cursor < len(tokens) else ""

    def consume(expected=None):
        nonlocal cursor
        if cursor >= len(tokens):
            raise SemanticValidationError("Sigma condition is incomplete.")
        value = tokens[cursor]
        if expected is not None and value.casefold() != expected:
            raise SemanticValidationError("Sigma condition has unbalanced parentheses or operators.")
        cursor += 1
        return value

    def primary(depth=0):
        if depth > 16:
            raise SemanticValidationError("Sigma condition nesting is too deep.")
        token = peek()
        if token == "(":
            consume("(")
            node = parse_or(depth + 1)
            consume(")")
            return node
        if not token or token in {")", "and", "or", "not"}:
            raise SemanticValidationError("Sigma condition expected a selector.")
        if token == "all" or token.isdigit():
            quantifier = consume()
            consume("of")
            pattern = consume()
            if pattern.casefold() == "them":
                names = list(selectors)
            elif pattern.endswith("*"):
                prefix = pattern[:-1]
                names = [name for name in selectors if name.startswith(prefix)]
            else:
                names = [pattern] if pattern in selectors else []
            if not names:
                raise SemanticValidationError("Sigma quantifier references no known selectors.")
            threshold = len(names) if quantifier.casefold() == "all" else int(quantifier)
            if threshold < 1 or threshold > len(names):
                raise SemanticValidationError("Sigma selector quantifier is outside its match set.")
            return ("of", threshold, tuple(names))
        name = consume()
        if name not in selectors:
            raise SemanticValidationError("Sigma condition references an unknown selector.")
        return ("selector", name)

    def parse_not(depth=0):
        if peek() == "not":
            consume("not")
            return ("not", parse_not(depth + 1))
        return primary(depth)

    def parse_and(depth=0):
        node = parse_not(depth)
        while peek() == "and":
            consume("and")
            node = ("and", node, parse_not(depth))
        return node

    def parse_or(depth=0):
        node = parse_and(depth)
        while peek() == "or":
            consume("or")
            node = ("or", node, parse_and(depth))
        return node

    tree = parse_or()
    if cursor != len(tokens):
        raise SemanticValidationError("Sigma condition contains trailing or unsupported syntax.")
    return tree, selectors


def _sigma_field_value(event: dict[str, Any], field: str) -> tuple[bool, Any]:
    """Resolve a Sigma field from a flat key or a bounded dotted JSON path."""
    if field in event:
        return True, event[field]
    parts = field.split(".")
    if len(parts) < 2 or any(not part for part in parts):
        return False, None
    current: Any = event
    for part in parts:
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


WINDASH_TRANSLATION = str.maketrans({
    "-": "-", "/": "-", "–": "-", "—": "-", "―": "-",
})


def _sigma_match(selection: dict[str, Any], event: dict[str, Any]) -> bool:
    for expression, expected in selection.items():
        if not isinstance(expression, str) or not expression or len(expression) > 128:
            raise SemanticValidationError("Invalid Sigma field expression.")
        parts = expression.split("|")
        if len(parts) > 3 or not parts[0]:
            raise SemanticValidationError("Unsupported Sigma field modifier.")
        modifiers = parts[1:]
        allowed = {"endswith", "startswith", "contains", "cidr", "gt", "gte", "lt", "lte", "exists", "all", "windash", "cased"}
        if len(set(modifiers)) != len(modifiers) or any(
            modifier not in allowed for modifier in modifiers
        ):
            raise SemanticValidationError("Unsupported Sigma field modifier.")
        operators = [modifier for modifier in modifiers if modifier not in {"all", "windash", "cased"}]
        if len(operators) > 1:
            raise SemanticValidationError("Only one Sigma field modifier is supported.")
        field = parts[0]
        operator = operators[0] if operators else "equals"
        require_all = "all" in modifiers
        require_windash = "windash" in modifiers
        require_cased = "cased" in modifiers
        if require_windash and (
            require_all or operator in {"exists", "cidr", "gt", "gte", "lt", "lte"}
        ):
            raise SemanticValidationError("Sigma windash cannot be combined with all or non-string modifiers.")
        if require_cased and operator in {"exists", "cidr", "gt", "gte", "lt", "lte"}:
            raise SemanticValidationError("Sigma cased requires string matching.")
        if any(ch in field for ch in "*?[]") or field.startswith("|"):
            raise SemanticValidationError("Sigma field wildcards and references are unsupported.")
        if operator == "exists":
            if require_all or not isinstance(expected, bool):
                raise SemanticValidationError("Sigma exists modifier requires one boolean value.")
            present, _actual = _sigma_field_value(event, field)
            if present is not expected:
                return False
            continue
        present, actual = _sigma_field_value(event, field)
        if not present:
            return False
        values = expected if isinstance(expected, list) else [expected]
        if not values or len(values) > 32:
            raise SemanticValidationError("Sigma value list is empty or too large.")
        if not all(isinstance(value, (str, int, float, bool)) for value in values):
            raise SemanticValidationError("Sigma values must be scalar.")
        if operator == "cidr":
            if not all(isinstance(value, str) for value in values):
                raise SemanticValidationError("Sigma CIDR values must be strings.")
            for value in values:
                try:
                    ipaddress.ip_network(value, strict=False)
                except ValueError as exc:
                    raise SemanticValidationError("Invalid Sigma CIDR value.") from exc
        elif operator in {"gt", "gte", "lt", "lte"}:
            try:
                finite_numbers = all(
                    isinstance(value, (int, float)) and not isinstance(value, bool)
                    and math.isfinite(float(value)) for value in values
                )
            except (OverflowError, TypeError, ValueError):
                finite_numbers = False
            if not finite_numbers:
                raise SemanticValidationError("Sigma numeric modifiers require finite numbers.")
        elif operator in {"endswith", "startswith", "contains"} or require_windash or require_cased:
            if not all(isinstance(value, str) for value in values):
                raise SemanticValidationError("Sigma string modifiers require string values.")
        if not isinstance(actual, (str, int, float, bool)):
            return False
        if require_windash and not isinstance(actual, str):
            return False

        def one(value: Any) -> bool:
            comparison_actual = actual
            comparison_value = value
            if require_windash:
                comparison_actual = actual.translate(WINDASH_TRANSLATION)
                comparison_value = value.translate(WINDASH_TRANSLATION)
            if operator == "cidr":
                if not isinstance(actual, str) or not isinstance(value, str):
                    return False
                network = ipaddress.ip_network(value, strict=False)
                try:
                    address = ipaddress.ip_address(actual)
                except ValueError:
                    return False
                return address in network
            if operator in {"gt", "gte", "lt", "lte"}:
                if (isinstance(actual, bool) or not isinstance(actual, (int, float))
                        or isinstance(value, bool) or not isinstance(value, (int, float))):
                    return False
                if operator == "gt":
                    return actual > value
                if operator == "gte":
                    return actual >= value
                if operator == "lt":
                    return actual < value
                return actual <= value
            if isinstance(comparison_actual, str) and isinstance(comparison_value, str):
                if require_cased:
                    actual_text, expected_text = comparison_actual, comparison_value
                else:
                    actual_text, expected_text = comparison_actual.casefold(), comparison_value.casefold()
                if operator == "endswith":
                    return actual_text.endswith(expected_text)
                if operator == "startswith":
                    return actual_text.startswith(expected_text)
                if operator == "contains":
                    return expected_text in actual_text
                return operator == "equals" and actual_text == expected_text
            return operator == "equals" and type(comparison_actual) is type(comparison_value) and comparison_actual == comparison_value

        matched = all(one(value) for value in values) if require_all else any(
            one(value) for value in values
        )
        if not matched:
            return False
    return True

def _sigma_evaluate(tree, selectors, event):
    operator = tree[0]
    if operator == "selector":
        return _sigma_match(selectors[tree[1]], event)
    if operator == "not":
        return not _sigma_evaluate(tree[1], selectors, event)
    if operator == "and":
        return (_sigma_evaluate(tree[1], selectors, event)
                and _sigma_evaluate(tree[2], selectors, event))
    if operator == "or":
        return (_sigma_evaluate(tree[1], selectors, event)
                or _sigma_evaluate(tree[2], selectors, event))
    if operator == "of":
        hits = sum(_sigma_match(selectors[name], event) for name in tree[2])
        return hits >= tree[1]
    raise SemanticValidationError("Invalid Sigma condition tree.")

def validate_sigma_semantics(rule_text: str, positive_events: list[dict[str, Any]],
                             negative_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate a restricted Sigma boolean-condition subset against synthetic events."""
    raw = _bounded_rule(rule_text)
    if not isinstance(positive_events, list) or not isinstance(negative_events, list):
        raise SemanticValidationError("Positive and negative fixtures must be event arrays.")
    if len(positive_events) > 100 or len(negative_events) > 100:
        raise SemanticValidationError("At most 100 positive and 100 negative events are allowed.")
    if not positive_events or not negative_events:
        raise SemanticValidationError("At least one positive and one negative fixture are required.")
    try:
        import yaml
        from yaml.tokens import AliasToken, AnchorToken, TagToken

        class UniqueKeyLoader(yaml.SafeLoader):
            pass

        def construct_unique_mapping(loader, node, deep=False):
            mapping = {}
            for key_node, value_node in node.value:
                key = loader.construct_object(key_node, deep=deep)
                if key == "<<":
                    raise SemanticValidationError("YAML merge keys are unsupported.")
                if key in mapping:
                    raise SemanticValidationError("Duplicate YAML mapping keys are unsupported.")
                mapping[key] = loader.construct_object(value_node, deep=deep)
            return mapping

        UniqueKeyLoader.add_constructor(
            yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_unique_mapping
        )
        text = raw.decode("utf-8")
        tokens = list(yaml.scan(text))
        if any(isinstance(token, (AliasToken, AnchorToken, TagToken)) for token in tokens):
            raise SemanticValidationError("YAML anchors, aliases and explicit tags are unsupported.")
        parsed = yaml.load(text, Loader=UniqueKeyLoader)
    except SemanticValidationError:
        raise
    except Exception as exc:
        raise SemanticValidationError(f"Sigma YAML parsing failed: {type(exc).__name__}.") from exc
    if not isinstance(parsed, dict):
        raise SemanticValidationError("Sigma document must be a mapping.")
    condition_tree, selectors = _sigma_condition(parsed)
    if sum(len(selector) for selector in selectors.values()) > 64:
        raise SemanticValidationError("Sigma selectors contain too many fields.")
    try:
        for event in positive_events + negative_events:
            if not isinstance(event, dict) or len(
                json.dumps(event, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            ) > MAX_FIXTURE_BYTES:
                raise SemanticValidationError("Fixture event is invalid or exceeds 256 KiB.")
    except (TypeError, ValueError):
        raise SemanticValidationError("Fixture event must contain JSON-compatible values.") from None
    positive_hits = sum(
        _sigma_evaluate(condition_tree, selectors, event) for event in positive_events
    )
    negative_hits = sum(
        _sigma_evaluate(condition_tree, selectors, event) for event in negative_events
    )
    passed = positive_hits == len(positive_events) and negative_hits == 0
    return {
        "valid": passed,
        "available": True,
        "engine": "sigma-restricted-evaluator",
        "validation_level": "semantic_fixture",
        "positive_total": len(positive_events),
        "positive_hits": positive_hits,
        "negative_total": len(negative_events),
        "negative_hits": negative_hits,
        "false_negatives": len(positive_events) - positive_hits,
        "false_positives": negative_hits,
        "supported_subset": "named selector mappings; and/or/not with parentheses; 1/all/N of selector* and them; flat or dotted JSON field paths; scalar/list values; equals/endswith/startswith/contains with optional all/cased/windash modifiers; cidr; numeric gt/gte/lt/lte; exists",
        "live_targets_contacted": False,
        "deployment_performed": False,
        "malware_sample_executed": False,
    }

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
