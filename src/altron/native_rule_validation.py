"""Bounded native syntax validation for untrusted detection-rule candidates.

This module parses/compiles rule text only. It never loads rules into a live
sensor, scans a target, deploys rules, or executes a malware sample.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

MAX_RULE_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 8 * 1024
DEFAULT_TIMEOUT_SECONDS = 15
MAX_TIMEOUT_SECONDS = 60


class NativeRuleValidationError(ValueError):
    """Raised when native validation cannot safely be started."""


class NativeRuleValidator:
    """Run pinned/installed native parsers with bounded inputs and timeouts.

    The caller is responsible for running this validator in a disposable CI
    worker/container. A subprocess timeout and temporary directory are useful
    controls, but are not an OS security sandbox.
    """

    def __init__(self, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS):
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
            raise ValueError("timeout_seconds must be an integer.")
        if not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError(f"timeout_seconds must be between 1 and {MAX_TIMEOUT_SECONDS}.")
        self.timeout_seconds = timeout_seconds

    @staticmethod
    def available_engines() -> dict:
        sigma = shutil.which("sigma") or shutil.which("sigma-cli")
        return {
            "sigma": bool(sigma),
            "yara": bool(shutil.which("yarac")),
            "suricata": bool(shutil.which("suricata")),
        }

    @staticmethod
    def _validate_input(rule_format: str, content: str) -> tuple[str, bytes]:
        fmt = str(rule_format or "").strip().lower()
        if fmt not in {"sigma", "yara", "suricata"}:
            raise NativeRuleValidationError("Rule format must be Sigma, YARA or Suricata.")
        if not isinstance(content, str) or not content.strip() or "\x00" in content:
            raise NativeRuleValidationError("Rule content must be non-empty text without NUL bytes.")
        if fmt == "yara" and re.search(r"""(?im)^\s*(?:include|import)\s+["']""", content):
            raise NativeRuleValidationError("YARA include/import directives are not allowed in isolated candidate validation.")
        encoded = content.encode("utf-8")
        if len(encoded) > MAX_RULE_BYTES:
            raise NativeRuleValidationError("Rule content exceeds the 64 KiB native-validation limit.")
        return fmt, encoded

    @staticmethod
    def _read_output(path: Path) -> str:
        try:
            with path.open("rb") as stream:
                data = stream.read(MAX_OUTPUT_BYTES + 1)
            suffix = "…[truncated]" if len(data) > MAX_OUTPUT_BYTES else ""
            return data[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace") + suffix
        except OSError:
            return ""

    def validate(
        self,
        rule_format: str,
        content: str,
        *,
        suricata_config: Optional[str] = None,
    ) -> dict:
        fmt, encoded = self._validate_input(rule_format, content)
        executable = {
            "sigma": shutil.which("sigma") or shutil.which("sigma-cli"),
            "yara": shutil.which("yarac"),
            "suricata": shutil.which("suricata"),
        }[fmt]
        if not executable:
            return {
                "valid": False,
                "available": False,
                "engine": fmt,
                "validator": "native",
                "error": f"Native {fmt} validator is not installed.",
                "native_engine_executed": False,
                "deployment_performed": False,
                "target_scanned": False,
            }

        if os.environ.get("ULTRON_NATIVE_VALIDATION_DISPOSABLE") != "1":
            return {
                "valid": False,
                "available": False,
                "engine": fmt,
                "validator": "native",
                "error": "Native validation is disabled outside an explicitly disposable worker.",
                "native_engine_executed": False,
                "deployment_performed": False,
                "target_scanned": False,
                "malware_sample_executed": False,
            }

        if fmt == "suricata":
            if not suricata_config:
                raise NativeRuleValidationError(
                    "A trusted Suricata configuration path is required for -T validation."
                )
            config = Path(suricata_config).expanduser().resolve()
            if not config.is_file():
                raise NativeRuleValidationError("The supplied Suricata configuration file does not exist.")

        with tempfile.TemporaryDirectory(prefix="ultron-rule-check-") as work:
            root = Path(work)
            rule_path = root / {"sigma": "candidate.yml", "yara": "candidate.yar", "suricata": "candidate.rules"}[fmt]
            output_path = root / "native-validator.log"
            compiled_path = root / "candidate.yarc"
            rule_path.write_bytes(encoded)

            if fmt == "suricata":
                (root / "suricata-logs").mkdir()

            if fmt == "sigma":
                argv = [executable, "check", str(rule_path)]
            elif fmt == "yara":
                argv = [executable, str(rule_path), str(compiled_path)]
            else:
                argv = [
                    executable, "-T", "-c", str(config), "-S", str(rule_path),
                    "-l", str(root / "suricata-logs"),
                ]

            try:
                with output_path.open("wb") as output:
                    completed = subprocess.run(
                        argv,
                        stdin=subprocess.DEVNULL,
                        stdout=output,
                        stderr=subprocess.STDOUT,
                        cwd=str(root),
                        env={
                            "PATH": os.environ.get("PATH", os.defpath),
                            "HOME": str(root),
                            "TMPDIR": str(root),
                            "LANG": "C",
                            "LC_ALL": "C",
                        },
                        shell=False,
                        check=False,
                        timeout=self.timeout_seconds,
                        close_fds=True,
                    )
            except subprocess.TimeoutExpired:
                return {
                    "valid": False, "available": True, "engine": fmt,
                    "validator": "native", "error": "Native validator timed out.",
                    "output": self._read_output(output_path),
                    "native_engine_executed": True, "deployment_performed": False,
                    "target_scanned": False,
                }
            except OSError as exc:
                return {
                    "valid": False, "available": True, "engine": fmt,
                    "validator": "native", "error": f"Native validator could not start: {type(exc).__name__}.",
                    "output": self._read_output(output_path),
                    "native_engine_executed": False, "deployment_performed": False,
                    "target_scanned": False,
                }

            output = self._read_output(output_path)
            valid = completed.returncode == 0
            if fmt == "yara" and valid:
                valid = compiled_path.is_file() and compiled_path.stat().st_size > 0
            return {
                "valid": valid,
                "available": True,
                "engine": fmt,
                "validator": "native",
                "returncode": completed.returncode,
                "output": output,
                "error": "" if valid else "Native rule validation failed.",
                "native_engine_executed": True,
                "deployment_performed": False,
                "target_scanned": False,
                "malware_sample_executed": False,
                "note": "Native syntax/config validation only; this is not a sandbox or deployment.",
            }
