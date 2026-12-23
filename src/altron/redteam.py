"""Authorized-scope passive red-team assessment planning and checks."""
from __future__ import annotations
import ipaddress, json, socket
from urllib.parse import urlsplit
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
from urllib.error import URLError, HTTPError

class RedTeamScope:
    def __init__(self, targets=None):
        self.targets = set()
        for target in targets or []: self.add(target)

    def add(self, target):
        value = str(target).strip()
        if not value or len(value) > 253: raise ValueError("Invalid scope entry.")
        if "://" in value:
            parsed = urlsplit(value)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("Only explicit HTTPS origins may be registered.")
            value = parsed.hostname.lower()
        else:
            value = value.lower()
        try: ipaddress.ip_address(value)
        except ValueError:
            if not all(part and len(part) <= 63 for part in value.split(".")) or "." not in value:
                raise ValueError("Scope entry must be an exact IP or hostname.")
        self.targets.add(value)
        return sorted(self.targets)

    def contains(self, host):
        return str(host or "").lower().rstrip(".") in self.targets

    def plan(self):
        return {"scope": sorted(self.targets), "checks": [
            "HTTPS response security-header review", "TLS certificate metadata review",
            "Public DNS and service inventory from approved sources"],
            "excluded": ["credential attacks", "exploitation", "fuzzing", "denial of service",
                         "arbitrary port scanning", "out-of-scope redirects"]}

class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class PassiveWebAssessment:
    SECURITY_HEADERS = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy",
    }
    def __init__(self, scope: RedTeamScope, timeout=5):
        self.scope, self.timeout = scope, max(2, min(10, int(timeout)))

    def inspect_https(self, url):
        parsed = urlsplit(str(url))
        if parsed.scheme != "https" or not parsed.hostname or not self.scope.contains(parsed.hostname):
            raise PermissionError("Target is not an explicitly registered HTTPS scope asset.")
        if parsed.port not in (None, 443):
            raise PermissionError("Only the standard HTTPS port is allowed.")
        request = Request(url, headers={"User-Agent": "AI-IPDS-ALTRON-PassiveAudit/1.0"}, method="GET")
        try:
            opener = build_opener(_NoRedirect())
            with opener.open(request, timeout=self.timeout) as response:
                headers = {k.lower(): v for k, v in response.headers.items()}
                status = response.status
                final = urlsplit(response.geturl())
                if final.scheme != "https" or not self.scope.contains(final.hostname):
                    raise PermissionError("Redirect left the registered HTTPS scope.")
        except (URLError, HTTPError, TimeoutError, OSError) as exc:
            return {"target": parsed.hostname, "status": "error", "error": str(exc)[:200]}
        findings = [{"check": label, "status": "present" if key in headers else "missing"}
                    for key, label in self.SECURITY_HEADERS.items()]
        return {"target": parsed.hostname, "http_status": status, "findings": findings,
                "mode": "passive_https_get", "no_exploitation": True}
