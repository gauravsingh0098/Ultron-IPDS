"""NVIDIA NIM hosted inference client for ULTRON.
The API key is read only from NVIDIA_API_KEY and is never persisted.
"""
from __future__ import annotations
import json
import os
import re
import urllib.error
import urllib.request

def _redact_sensitive_context(value: str) -> str:
    """Remove common header, assignment, and JSON-style credentials."""
    text = str(value or "")[:3000]
    text = re.sub(
        r"(?i)(authorization\s*:\s*(?:basic|bearer)\s+)[^\s,;]+",
        r"\1[REDACTED]", text,
    )
    text = re.sub(
        r"(?i)([\"']?authorization[\"']?\s*[:=]\s*[\"']?(?:basic|bearer)\s+)[\"']?[^\"'\s,;}&]+",
        r"\1[REDACTED]", text,
    )
    text = re.sub(
        r"(?i)([\"']?(?:cookie|set-cookie)[\"']?\s*[:=]\s*[\"']?)[^\"'\r\n]+",
        r"\1[REDACTED]", text,
    )
    sensitive_key = (
        r"password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|"
        r"api[_-]?key|client[_-]?secret|secret|secret[_-]?key|private[_-]?key|session"
    )
    text = re.sub(
        rf"(?i)([\"']?(?:{sensitive_key})[\"']?\s*[:=]\s*[\"']?)[^\"'\s,;}}&]+",
        r"\1[REDACTED]", text,
    )
    text = re.sub(
        r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}",
        r"\1[REDACTED]", text,
    )
    return text

class NvidiaNimClient:
    BASE_URL = "https://integrate.api.nvidia.com/v1/chat/completions"

    def __init__(self, model: str, timeout: int = 45):
        key = os.environ.get("NVIDIA_API_KEY", "").strip()
        if not key:
            raise RuntimeError("NVIDIA_API_KEY is not configured.")
        if len(key) > 512 or any(ch.isspace() for ch in key):
            raise ValueError("NVIDIA_API_KEY has an invalid format.")
        self._api_key = key
        self.model = str(model or "").strip()[:128]
        if not self.model:
            raise ValueError("NVIDIA model name cannot be empty.")
        self.timeout = max(5, min(180, int(timeout)))

    def chat_json(self, system: str, user: str) -> dict:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": str(system)[:6000]},
                {"role": "user", "content": _redact_sensitive_context(user)},
            ],
            "temperature": 0.1,
            "max_tokens": 500,
            "stream": False,
        }
        request = urllib.request.Request(
            self.BASE_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": "Bearer " + self._api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = json.loads(response.read(1_000_000).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError("NVIDIA NIM request failed (HTTP %s)." % exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise RuntimeError("NVIDIA NIM is unavailable or the request timed out.") from None
        choices = raw.get("choices") if isinstance(raw, dict) else None
        if not isinstance(choices, list) or not choices:
            raise RuntimeError("NVIDIA NIM returned an unexpected response.")
        message = choices[0].get("message", {}) if isinstance(choices[0], dict) else {}
        content = message.get("content", "") if isinstance(message, dict) else ""
        if not isinstance(content, str):
            raise RuntimeError("NVIDIA NIM returned an unsupported response format.")
        try:
            value = json.loads(content.strip())
        except (ValueError, TypeError):
            raise RuntimeError("NVIDIA NIM did not return valid JSON.") from None
        if not isinstance(value, dict):
            raise RuntimeError("NVIDIA NIM returned a non-object response.")
        return value
