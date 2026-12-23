"""Opt-in external threat-intelligence providers for ULTRON.

VirusTotal is queried only when an analyst explicitly invokes the live lookup
tool. API credentials are read from the environment and never persisted.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from .threat_intel import normalize_indicator


class VirusTotalProvider:
    BASE_URL = "https://www.virustotal.com/api/v3"
    MAX_RESPONSE_BYTES = 262_144

    def __init__(self, api_key=None, timeout=8, cache_ttl=300,
                 opener=None, clock=time.time, cache_size=256):
        self._api_key = api_key
        self.timeout = max(3, min(20, int(timeout)))
        self.cache_ttl = max(30, min(3600, int(cache_ttl)))
        self._opener = opener or urlopen
        self._clock = clock
        self._cache_size = max(16, min(1024, int(cache_size)))
        self._cache = OrderedDict()
        self._lock = threading.RLock()

    @staticmethod
    def _normalize(value):
        raw = str(value or "").strip()
        if raw.lower().startswith(("http://", "https://")):
            parsed = urlsplit(raw)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                raise ValueError("Only valid HTTP or HTTPS URLs can be looked up.")
            if parsed.username or parsed.password:
                raise ValueError("URLs containing embedded credentials are rejected.")
            host_raw = parsed.hostname
            try:
                address = ipaddress.ip_address(host_raw)
                host = address.compressed
            except ValueError:
                address = None
                host, _host_kind = normalize_indicator(host_raw, "domain")
            if address is not None and not address.is_global:
                raise ValueError("Private and non-global URL hosts are not sent to external providers.")
            if host in {"localhost"} or host.endswith((".local", ".internal")):
                raise ValueError("Local hostnames are not sent to external providers.")
            try:
                port = parsed.port
            except ValueError:
                raise ValueError("URL port is invalid.") from None
            authority = "[" + host + "]" if address is not None and address.version == 6 else host
            netloc = authority + ((":" + str(port)) if port else "")
            canonical = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
            if len(canonical) > 2048:
                raise ValueError("URL indicator is too long.")
            return canonical, "url", host
        indicator, kind = normalize_indicator(raw)
        if kind == "ip" and not ipaddress.ip_address(indicator).is_global:
            raise ValueError("Private and non-global IP addresses are not sent to external providers.")
        return indicator, kind, indicator if kind == "domain" else kind

    @staticmethod
    def _endpoint(indicator, kind):
        if kind == "url":
            url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
            return "/urls/" + quote(url_id, safe="")
        resource = {"ip": "ip_addresses", "domain": "domains",
                    "md5": "files", "sha1": "files", "sha256": "files"}[kind]
        return "/" + resource + "/" + quote(indicator, safe="")

    def lookup(self, value):
        indicator, kind, display = self._normalize(value)
        api_key = self._api_key or os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("Live threat intelligence is disabled: VIRUSTOTAL_API_KEY is not configured.")
        if len(api_key) > 512 or any(ch.isspace() for ch in api_key):
            raise RuntimeError("VIRUSTOTAL_API_KEY has an invalid format.")
        cache_key = hashlib.sha256((kind + "\0" + indicator).encode("utf-8")).hexdigest()
        now = self._clock()
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached and cached[0] > now:
                self._cache.move_to_end(cache_key)
                result = dict(cached[1])
                result["cache"] = "hit"
                return result
            if cached:
                self._cache.pop(cache_key, None)

        request = Request(
            self.BASE_URL + self._endpoint(indicator, kind),
            headers={"x-apikey": api_key, "Accept": "application/json"},
            method="GET",
        )
        try:
            with self._opener(request, timeout=self.timeout) as response:
                raw = response.read(self.MAX_RESPONSE_BYTES + 1)
            if len(raw) > self.MAX_RESPONSE_BYTES:
                raise RuntimeError("Threat-intelligence provider response exceeded the size limit.")
            payload = json.loads(raw.decode("utf-8"))
        except HTTPError as exc:
            if exc.code == 404:
                return {"provider": "virustotal", "indicator": display, "kind": kind,
                        "reputation": "unknown", "reason": "No provider record exists.",
                        "cache": "miss"}
            if exc.code == 429:
                raise RuntimeError("Threat-intelligence provider rate limit reached.") from None
            raise RuntimeError("Threat-intelligence provider request failed (HTTP %s)." % exc.code) from None
        except (URLError, TimeoutError, OSError):
            raise RuntimeError("Threat-intelligence provider is unavailable or timed out.") from None
        except (UnicodeError, ValueError, TypeError):
            raise RuntimeError("Threat-intelligence provider returned an invalid response.") from None

        data = payload.get("data", {}) if isinstance(payload, dict) else {}
        attributes = data.get("attributes", {}) if isinstance(data, dict) else {}
        if not isinstance(attributes, dict):
            attributes = {}
        stats = attributes.get("last_analysis_stats", {})
        if not isinstance(stats, dict):
            stats = {}
        counts = {}
        for key in ("malicious", "suspicious", "harmless", "undetected", "timeout"):
            try:
                counts[key] = max(0, min(10000, int(stats.get(key, 0))))
            except (TypeError, ValueError, OverflowError):
                counts[key] = 0
        if counts["malicious"] > 0:
            verdict = "malicious"
        elif counts["suspicious"] > 0:
            verdict = "suspicious"
        elif sum(counts.values()) > 0:
            verdict = "no_malicious_detections"
        else:
            verdict = "unknown"

        try:
            provider_reputation = max(-100000, min(100000, int(attributes.get("reputation", 0) or 0)))
        except (TypeError, ValueError, OverflowError):
            provider_reputation = 0
        result = {
            "provider": "virustotal",
            "indicator": display,
            "kind": kind,
            "reputation": verdict,
            "analysis_stats": counts,
            "provider_reputation": provider_reputation,
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
            "cache": "miss",
            "interpretation": "Provider detections are third-party signals, not proof of compromise or safety.",
        }
        with self._lock:
            self._cache[cache_key] = (now + self.cache_ttl, dict(result))
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return result
