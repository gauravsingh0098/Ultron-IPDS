"""Bounded, metadata-only parser for Suricata EVE JSONL alert records.

Only the alert event type is accepted. Packet payloads, HTTP/DNS fields,
signatures, raw JSON and other provider data are never returned or persisted.
The adapter produces normalized advisory network events; it never contacts a
sensor, starts Suricata, or performs response actions.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_LINES = 10_000
MAX_EVENTS = 500


def _timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("EVE alert timestamp is missing.")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except (TypeError, ValueError, OverflowError):
        raise ValueError("EVE alert timestamp is invalid.") from None
    if parsed.tzinfo is None:
        raise ValueError("EVE alert timestamp must include a timezone.")
    return parsed.astimezone(timezone.utc).isoformat()


def _address(value: Any, field: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value)))
    except (TypeError, ValueError):
        raise ValueError(f"EVE {field} is not a valid IP address.") from None


def _strict_int(value: Any, field: str, low: int, high: int) -> int:
    if isinstance(value, bool):
        raise ValueError(f"EVE {field} is invalid.")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value.strip()):
        result = int(value.strip())
    else:
        raise ValueError(f"EVE {field} is invalid.")
    if not low <= result <= high:
        raise ValueError(f"EVE {field} is outside the supported range.")
    return result


def _port(value: Any, field: str) -> int | None:
    if isinstance(value, bool):
        raise ValueError(f"EVE {field} is invalid.")
    if value is None or value == "":
        return None
    if value == 0 or value == "0":
        # Suricata uses port zero for protocols where transport ports do not apply.
        return None
    return _strict_int(value, field, 1, 65535)


class SuricataEVEAdapter:
    """Parse alert-only EVE JSONL into bounded normalized network events."""

    @classmethod
    def parse(cls, document: str | bytes) -> dict:
        if isinstance(document, str):
            raw = document.encode("utf-8")
        elif isinstance(document, bytes):
            raw = document
        else:
            raise ValueError("EVE input must be UTF-8 text or bytes.")
        if not raw or len(raw) > MAX_INPUT_BYTES:
            raise ValueError("EVE input must be non-empty and no larger than 5 MiB.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("EVE input must be valid UTF-8.") from None

        events = []
        rejected = 0
        ignored = 0
        seen = set()
        lines = text.splitlines()
        truncated = len(lines) > MAX_LINES
        lines_processed = 0
        for line in lines[:MAX_LINES]:
            lines_processed += 1
            if not line.strip():
                continue
            if len(line.encode("utf-8")) > MAX_LINE_BYTES:
                rejected += 1
                continue
            try:
                record = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                rejected += 1
                continue
            if not isinstance(record, dict):
                rejected += 1
                continue
            if record.get("event_type") != "alert":
                ignored += 1
                continue
            alert = record.get("alert")
            if not isinstance(alert, dict):
                rejected += 1
                continue
            try:
                observed_at = _timestamp(record.get("timestamp"))
                source_ip = _address(record.get("src_ip"), "src_ip")
                destination_ip = _address(record.get("dest_ip"), "dest_ip")
                signature_id = _strict_int(
                    alert.get("signature_id"), "signature_id", 1, 2_147_483_647
                )
                severity = _strict_int(alert.get("severity"), "severity", 1, 3)
                source_port = _port(record.get("src_port"), "src_port")
                destination_port = _port(record.get("dest_port"), "dest_port")
            except (TypeError, ValueError, OverflowError):
                rejected += 1
                continue

            app_protocol = str(record.get("app_proto") or "").lower()
            transport_protocol = str(record.get("proto") or "").lower()
            if app_protocol == "tls":
                protocol = "https"
            elif app_protocol in {"http", "https"}:
                protocol = app_protocol
            elif transport_protocol in {"tcp", "udp", "icmp"}:
                protocol = transport_protocol
            else:
                protocol = "unknown"

            fingerprint = "|".join((
                observed_at, source_ip, str(source_port or ""),
                destination_ip, str(destination_port or ""), protocol,
                str(signature_id), str(severity),
            ))
            event_id = "suricata-" + hashlib.sha256(
                fingerprint.encode("utf-8")
            ).hexdigest()[:24]
            if event_id in seen:
                continue
            seen.add(event_id)
            events.append({
                "event_id": event_id,
                "event_type": "network",
                "observed_at": observed_at,
                "host_id": "suricata-sensor",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "protocol": protocol,
                "source": "suricata_eve",
                "source_type": "network",
                "parse_quality": 95,
                "alert_signature_id": signature_id,
                "alert_severity": severity,
            })
            if len(events) >= MAX_EVENTS:
                truncated = truncated or lines_processed < min(len(lines), MAX_LINES)
                break

        return {
            "provider": "suricata_eve",
            "source_format": "eve-jsonl",
            "events": events,
            "accepted": len(events),
            "rejected": rejected,
            "ignored_non_alert": ignored,
            "lines_read": lines_processed,
            "truncated": truncated,
            "raw_records_retained": False,
            "payloads_retained": False,
            "signature_text_retained": False,
            "authority": "advisory_only",
            "response_actions_performed": False,
        }

    @classmethod
    def collect_file(cls, path: str | os.PathLike[str]) -> dict:
        selected = Path(path).expanduser()
        if selected.is_symlink():
            raise ValueError("EVE source must not be a symbolic link.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(str(selected), flags)
        try:
            with os.fdopen(descriptor, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("EVE source must be a regular file.")
                if info.st_size <= 0 or info.st_size > MAX_INPUT_BYTES:
                    raise ValueError("EVE source must be non-empty and no larger than 5 MiB.")
                raw = handle.read(MAX_INPUT_BYTES + 1)
        except Exception:
            # fdopen owns the descriptor after construction.
            raise
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError("EVE source exceeds the 5 MiB read limit.")
        result = cls.parse(raw)
        result["source_read"] = "local_file"
        return result
