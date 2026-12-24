"""Offline IOC intelligence store with typed indicators and bounded feed import.

No reputation is inferred from an unknown indicator. External lookups are not
performed by this module; imported source labels remain visible to analysts.
"""
from __future__ import annotations

import ipaddress
import os
import re
import sqlite3
import time
from pathlib import Path

from .sqlite_safety import check_schema_version, set_schema_version


_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}


def normalize_indicator(value: object, kind: str | None = None) -> tuple[str, str]:
    raw = str(value or "").strip()
    if not raw or len(raw) > 512:
        raise ValueError("Indicator is empty or too long.")

    if kind in (None, "ip"):
        try:
            return str(ipaddress.ip_address(raw)), "ip"
        except ValueError:
            if kind == "ip":
                raise ValueError("Invalid IP indicator.") from None

    if kind in (None, "hash", "md5", "sha1", "sha256"):
        compact = raw.lower()
        detected_hash = _HASH_LENGTHS.get(len(compact))
        if detected_hash and re.fullmatch(r"[0-9a-f]+", compact):
            if kind not in (None, "hash", detected_hash):
                raise ValueError("Hash length does not match the declared type.")
            return compact, detected_hash
        if kind in ("hash", "md5", "sha1", "sha256"):
            raise ValueError("Only valid MD5, SHA-1 and SHA-256 hex digests are supported.")

    if kind not in (None, "domain"):
        raise ValueError("Unsupported indicator type.")
    if re.fullmatch(r"[0-9.]+", raw):
        raise ValueError("Malformed numeric IP indicator is not a domain.")
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses cannot be registered as domain indicators.")
    domain = raw.rstrip(".").lower()
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Invalid domain indicator.") from None
    if len(domain) > 253 or "." not in domain:
        raise ValueError("Invalid domain indicator.")
    labels = domain.split(".")
    if any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Invalid domain indicator.")
    return domain, "domain"


class ThreatIntelStore:
    """SQLite-backed local IOC set with expiry and feed provenance."""

    SCHEMA_VERSION = 1

    def __init__(self, path="logs/altron_threat_intel.sqlite3"):
        self.path = str(path)
        if self.path == ":memory:":
            raise ValueError("Threat intelligence requires a persistent filesystem database.")
        Path(path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        db = self._connect()
        try:
            check_schema_version(db, self.SCHEMA_VERSION, "threat intelligence store")
            db.execute("""CREATE TABLE IF NOT EXISTS indicators (
                indicator TEXT PRIMARY KEY, kind TEXT NOT NULL, confidence INTEGER NOT NULL,
                source TEXT NOT NULL, first_seen REAL NOT NULL, expires_at REAL)""")
            db.execute("CREATE INDEX IF NOT EXISTS idx_ioc_expiry ON indicators(expires_at)")
            set_schema_version(db, self.SCHEMA_VERSION)
            db.commit()
        finally:
            db.close()
        if os.name == "posix":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=5000")
        return db

    def add_indicator(self, value, source, confidence=50, ttl_seconds=86400, kind=None):
        indicator, normalized_kind = normalize_indicator(value, kind)
        source = str(source or "").strip()
        if not source:
            raise ValueError("IOC source provenance is required.")
        if isinstance(confidence, bool):
            raise ValueError("Confidence must be an integer from 0 to 100.")
        confidence = max(0, min(100, int(confidence)))
        if isinstance(ttl_seconds, bool):
            raise ValueError("TTL must be an integer.")
        ttl = max(60, min(31536000, int(ttl_seconds)))
        now = time.time()
        db = self._connect()
        try:
            db.execute(
                "INSERT OR REPLACE INTO indicators VALUES(?,?,?,?,?,?)",
                (indicator, normalized_kind, confidence, str(source)[:120], now, now + ttl),
            )
            db.commit()
        finally:
            db.close()
        return self.lookup(indicator)

    def add_ip(self, value, source, confidence=50, ttl_seconds=86400):
        return self.add_indicator(value, source, confidence, ttl_seconds, kind="ip")

    def import_feed(self, records, source, confidence=50, ttl_seconds=86400, limit=5000):
        """Import a bounded list of strings or {value, kind} records."""
        if not isinstance(records, list):
            raise ValueError("IOC feed must be a list.")
        accepted, rejected = 0, 0
        errors = []
        for index, record in enumerate(records[:max(1, min(5000, int(limit)))]):
            if isinstance(record, dict):
                value, kind = record.get("value"), record.get("kind")
            else:
                value, kind = record, None
            try:
                self.add_indicator(value, source, confidence, ttl_seconds, kind=kind)
                accepted += 1
            except (TypeError, ValueError, OverflowError) as exc:
                rejected += 1
                if len(errors) < 20:
                    errors.append({"index": index, "reason": str(exc)[:120]})
        return {"accepted": accepted, "rejected": rejected, "errors": errors,
                "source": str(source)[:120], "processed": accepted + rejected}

    def lookup(self, value, kind=None):
        try:
            indicator, normalized_kind = normalize_indicator(value, kind)
        except (TypeError, ValueError):
            return {"indicator": str(value)[:128], "reputation": "unknown", "source": None}
        db = self._connect()
        try:
            row = db.execute(
                "SELECT kind,confidence,source,first_seen,expires_at FROM indicators WHERE indicator=?",
                (indicator,),
            ).fetchone()
            if row and row[4] is not None and row[4] <= time.time():
                db.execute("DELETE FROM indicators WHERE indicator=?", (indicator,))
                db.commit()
                row = None
        finally:
            db.close()
        if not row:
            return {"indicator": indicator, "kind": normalized_kind,
                    "reputation": "unknown", "source": None}
        return {"indicator": indicator, "kind": row[0], "confidence": row[1],
                "source": row[2], "first_seen": row[3], "expires_at": row[4],
                "reputation": "listed"}

    def lookup_many(self, values):
        if not isinstance(values, list):
            raise ValueError("Indicators must be a list.")
        return [self.lookup(value) for value in values[:100]]
