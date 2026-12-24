"""Privacy-preserving metadata for captured packet payloads.

Raw packet payloads remain available only to the in-memory detection pipeline.
Persistent packet/alert records retain a byte count and SHA-256 fingerprint,
not the original application data.
"""
from __future__ import annotations

import hashlib
from typing import Any


def payload_metadata(value: Any) -> dict[str, int | str | None]:
    """Return bounded, content-free metadata for a packet payload."""
    if value is None:
        raw = b""
    elif isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8", errors="replace")
    if not raw:
        return {"payload_bytes": 0, "payload_sha256": None}
    return {
        "payload_bytes": len(raw),
        "payload_sha256": hashlib.sha256(raw).hexdigest(),
    }


def payload_storage_marker(value: Any) -> str:
    """Return a legacy-column-compatible marker without retaining payload text."""
    metadata = payload_metadata(value)
    if not metadata["payload_bytes"]:
        return ""
    return (
        f"[payload omitted; bytes={metadata['payload_bytes']}; "
        f"sha256={metadata['payload_sha256']}]"
    )


def safe_http_path(value: Any) -> str:
    """Keep only the path component; never persist query or fragment values."""
    return str(value or "").split("?", 1)[0].split("#", 1)[0][:2048]
