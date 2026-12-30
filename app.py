#!/usr/bin/env python3
"""
IPDS Pro — Intrusion Prevention & Detection System
====================================================
Unified production backend (merged from app.py + main.py).

Features:
  1.  Multi-condition, context-aware signatures (false positive reduction)
  2.  Threat scoring per IP with weighted categories
  3.  Score decay over time + time-windowed behavior tracking
  4.  Attack correlation (multi-vector → CRITICAL alert)
  5.  HTTP protocol awareness (method / path / headers / body parsing)
  6.  Strike-based blocking: warn → temp block (5 min) → permanent block
  7.  BPF kernel-level filter + rate limiter per suspicious IP
  8.  Modular classes (DetectionEngine, ResponseEngine, MetricsTracker, …)
  9.  JSON structured logging + MetricsTracker (pps, aps, top attackers)
  10. Live Threat Scores tab + Correlations tab in HTML dashboard
  11. Suricata EVE-compatible JSONL logging (logs/ipds_eve.jsonl)
      — event_type: traffic | alert | block
      — deterministic flow_id (SHA-256 5-tuple), full HTTP sub-object,
        alert section with severity/action/threat_score, block expiry timestamps
      — SIEM-ready (Elastic, Splunk, Graylog)
  12. Geo Intelligence — GeoLite2 city/ASN lookup, TOR/VPN/cloud detection,
      per-IP attack tracking, live geo dashboard push
  13. Linux iptables bidirectional blocking (INPUT + OUTPUT rules)
  14. Severity/category colour maps for Qt-native detail pane fallback

Run as Administrator (Windows) or sudo (Linux) for firewall access.
"""

import csv
import hashlib
import html as _html
import ipaddress
import json
import logging
import os
import platform
import re
import sqlite3
import subprocess
import struct
import sys
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from threading import Event, Lock, Timer, Thread
from typing import Optional

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from core.sentinel_settings import SentinelSettings
from core.sentinel_agents import SentinelAgentOrchestrator
from altron import AltronBrain, AltronPolicy, HoneyPortManager, EvidenceVault
from altron.protection import ProtectionPlanner
from altron.redteam import RedTeamScope, PassiveWebAssessment
from altron.threat_intel import ThreatIntelStore
from altron.assistant import AltronTaskAssistant
from altron.network_policy import is_protected_address, is_public_unicast_address
from altron.firewall import IPBlocker
from altron.agent_runtime import AgentTool, UltronMultiAgentOrchestrator
from altron.action_approvals import ActionApprovalService
from altron.pcap import PcapAnalyzer
from altron.host_intel import HostTelemetryCollector
from altron.threat_intel_providers import VirusTotalProvider
from altron.endpoint_intel import EndpointEventStore, FileIntegrityMonitor, EndpointIntelligence
from altron.telemetry_adapters import EndpointTelemetryAdapter, EndpointTelemetryWorker
from altron.detection_engineering import DetectionEngineeringRegistry
from altron.rule_drafting import DetectionRuleDrafter
from altron.rule_deployment import RuleDeploymentService
from altron.telemetry_sanitization import payload_metadata, payload_storage_marker, safe_http_path
from altron.operational_status import build_operational_readiness

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QStatusBar, QSystemTrayIcon, QMenu,
    QMessageBox, QComboBox, QFrame, QInputDialog
)
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWebEngineCore import QWebEngineSettings
from PyQt6.QtCore import Qt, QUrl, QTimer, pyqtSignal, QObject, QThread
from PyQt6.QtGui import QColor, QPalette

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list, get_if_addr
    from scapy.utils import PcapNgReader
    SCAPY_OK = True
except ImportError:
    PcapNgReader = None
    SCAPY_OK = False

# Windows-only adapter enumeration; Linux uses Scapy's portable interface API.
get_windows_if_list = None
if SCAPY_OK and platform.system() == "Windows":
    try:
        from scapy.arch.windows import get_windows_if_list
    except ImportError:
        get_windows_if_list = None

# ── System monitoring (psutil + optional GPU) ──────────────────────────────────
try:
    import psutil
    PSUTIL_OK = True
except ImportError:
    PSUTIL_OK = False

try:
    import GPUtil
    GPUTIL_OK = True
except ImportError:
    GPUTIL_OK = False

try:
    import pynvml
    pynvml.nvmlInit()
    PYNVML_OK = True
except Exception:
    PYNVML_OK = False

# ══════════════════════════════════════════════════════════════════════════════
#  LOGGING SETUP — rotating file + JSON structured log
# ══════════════════════════════════════════════════════════════════════════════
os.makedirs("logs", exist_ok=True)
if os.name == "posix":
    try:
        os.chmod("logs", 0o700)
    except OSError:
        pass


class _JSONFormatter(logging.Formatter):
    def format(self, record):
        obj = {
            "ts":    datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "msg":   record.getMessage(),
        }
        if record.exc_info:
            obj["exc"] = self.formatException(record.exc_info)
        return json.dumps(obj)


log = logging.getLogger("IPDS")
log.setLevel(logging.DEBUG)
# Human-readable rotating log — explicit UTF-8 encoding for Windows cp1252 safety
_fh = RotatingFileHandler(
    "logs/ipds.log", maxBytes=5 * 1024 * 1024, backupCount=5,
    encoding="utf-8")
_fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
_fh.setLevel(logging.INFO)
log.addHandler(_fh)
# JSON structured log (for SIEM tools) — explicit UTF-8 encoding
_jh = RotatingFileHandler(
    "logs/ipds_structured.jsonl", maxBytes=10 * 1024 * 1024, backupCount=3,
    encoding="utf-8")
_jh.setFormatter(_JSONFormatter())
_jh.setLevel(logging.WARNING)
log.addHandler(_jh)
# Stream handler: force UTF-8 on Windows to avoid cp1252 UnicodeEncodeError
import io as _io
_sh = logging.StreamHandler(
    stream=_io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "buffer") else sys.stdout
)
_sh.setLevel(logging.WARNING)
_sh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
log.addHandler(_sh)



# ══════════════════════════════════════════════════════════════════════════════
#  EVE LOGGER — Suricata-compatible JSON Lines structured logging
#  Writes logs/ipds_eve.jsonl  (one JSON object per line, SIEM-ingestible)
#
#  Three event_type values:
#    "traffic" — every packet seen by the engine (flow metadata + payload snip)
#    "alert"   — every rule match / threshold trigger
#    "block"   — whenever an IP is temporarily or permanently blocked
#
#  Public API (module-level singleton  eve_log):
#    eve_log.log_traffic(pkt)
#    eve_log.log_alerts(pkt, alerts)
#    eve_log.log_block(ip, reason, permanent, *, src_port, dst_ip, dst_port, proto)
# ══════════════════════════════════════════════════════════════════════════════

# ── EVE constants ─────────────────────────────────────────────────────────────
_EVE_FILE         = os.path.join("logs", "ipds_eve.jsonl")
_EVE_MAX_BYTES    = 20 * 1024 * 1024   # 20 MB per file, then rotate
_EVE_BACKUPS      = 5

# Severity label → Suricata integer (1=highest)
_EVE_SEV_MAP = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}

# IPDS action → Suricata action string
_EVE_ACT_MAP = {
    "PERM_BLOCK": "blocked",
    "TEMP_BLOCK": "blocked",
    "ALERT":      "allowed",
    "MONITOR":    "allowed",
    "LOG":        "allowed",
}

# Headers safe to include in EVE output (no credentials/tokens)
_EVE_SAFE_HEADERS = {
    "accept", "accept-encoding", "accept-language",
    "cache-control", "connection", "origin",
    "x-forwarded-for", "x-real-ip",
}


def _eve_ts_now() -> str:
    """Current UTC time in Suricata EVE ISO-8601 format (µs precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _eve_flow_id(src: str, sport: int, dst: str, dport: int, proto: str) -> int:
    """
    Deterministic unsigned 64-bit flow ID from SHA-256 of the 5-tuple.
    Same connection always maps to the same ID within a session.
    """
    key = f"{src}:{sport}-{dst}:{dport}/{proto.upper()}"
    digest = hashlib.sha256(key.encode()).digest()
    return struct.unpack_from(">Q", digest)[0]


def _eve_build_http(http: Optional[dict]) -> Optional[dict]:
    """Convert HTTPParser.parse() output → Suricata-style http sub-object."""
    if not http:
        return None
    sec: dict = {}
    if http.get("host"):
        sec["hostname"] = str(http["host"])[:255]
    path = safe_http_path(http.get("path"))
    if path:
        sec["url"] = path[:2048]
    if http.get("method"):
        sec["http_method"] = http["method"].upper()
    ua = http.get("user_agent", "")
    if ua:
        sec["http_user_agent"] = ua[:512]
    headers = http.get("headers", {})
    ct = headers.get("content-type", "")
    if ct:
        sec["http_content_type"] = str(ct)[:256]
    cl = headers.get("content-length", "")
    if cl:
        try:
            sec["length"] = int(cl)
        except ValueError:
            pass
    safe_h = {str(k).lower(): str(v)[:512] for k, v in headers.items() if str(k).lower() in _EVE_SAFE_HEADERS}
    if safe_h:
        sec["request_headers"] = safe_h
    return sec or None


class _EveJsonlWriter:
    """Thread-safe rotating JSON-Lines writer (bypasses logging.Formatter)."""

    def __init__(self, path: str, max_bytes: int, backup_count: int):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._lock        = Lock()
        self._path        = path
        self._max_bytes   = max_bytes
        self._backup_count = backup_count
        self._fh          = open(path, "a", encoding="utf-8")  # noqa: WPS515

    def write(self, obj: dict) -> None:
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()
            # Manual size-based rotation
            try:
                if self._fh.tell() >= self._max_bytes > 0:
                    self._fh.close()
                    # Rotate: .jsonl → .jsonl.1 → .jsonl.2 …
                    for i in range(self._backup_count - 1, 0, -1):
                        src = f"{self._path}.{i}"
                        dst = f"{self._path}.{i + 1}"
                        if os.path.exists(src):
                            os.replace(src, dst)
                    if os.path.exists(self._path):
                        os.replace(self._path, f"{self._path}.1")
                    self._fh = open(self._path, "a", encoding="utf-8")
            except Exception:
                pass  # rotation failure is non-fatal — keep logging

    def close(self) -> None:
        with self._lock:
            try:
                self._fh.close()
            except Exception:
                pass


class EveLogger:
    """
    Suricata EVE-compatible JSON Lines logger for IPDS Pro.

    Instantiated once as the module-level singleton  eve_log.
    Called from three places in the packet pipeline:

      1.  CaptureWorker._handle()      → eve_log.log_traffic(pkt)
      2.  CaptureWorker._handle()      → eve_log.log_alerts(pkt, alerts)
      3.  ResponseEngine._block()      → eve_log.log_block(ip, reason, permanent)
    """

    def __init__(
        self,
        path:         str = _EVE_FILE,
        max_bytes:    int = _EVE_MAX_BYTES,
        backup_count: int = _EVE_BACKUPS,
    ):
        self._writer = _EveJsonlWriter(path, max_bytes, backup_count)

    # ── Public methods ────────────────────────────────────────────────────────

    def log_traffic(self, pkt: dict) -> None:
        """Write a 'traffic' event for every packet entering the engine."""
        self._writer.write(self._base(pkt, "traffic"))

    def log_alerts(self, pkt: dict, alerts: list) -> None:
        """Write one 'alert' event per matched rule / threshold trigger."""
        for alert in alerts:
            rec = self._base(pkt, "alert")
            rec["alert"] = self._alert_sec(alert)
            http_sec = _eve_build_http(pkt.get("http") or alert.get("http"))
            if http_sec:
                rec["http"] = http_sec
            self._writer.write(rec)

    def log_block(
        self,
        ip:        str,
        reason:    str,
        permanent: bool,
        *,
        src_port:  int = 0,
        dst_ip:    str = "",
        dst_port:  int = 0,
        proto:     str = "IP",
    ) -> None:
        """Write a 'block' event when ResponseEngine blocks an IP."""
        now = _eve_ts_now()
        expires = (
            None if permanent
            else datetime.fromtimestamp(
                time.time() + TEMP_BLOCK_SECS, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
        )
        rec: dict = {
            "timestamp":  now,
            "event_type": "block",
            "flow_id":    _eve_flow_id(ip, src_port, dst_ip, dst_port, proto),
            "src_ip":     ip,
            "src_port":   src_port,
            "dest_ip":    dst_ip,
            "dest_port":  dst_port,
            "proto":      proto.upper(),
            "block": {
                "blocked":    True,
                "block_type": "permanent" if permanent else "temporary",
                "reason":     reason,
                "expires":    expires,
                "blocked_at": now,
            },
        }
        self._writer.write(rec)

    def close(self) -> None:
        """Flush and close the underlying file handle."""
        self._writer.close()

    # ── Private helpers ───────────────────────────────────────────────────────

    def _base(self, pkt: dict, event_type: str) -> dict:
        """Fields common to all event types."""
        src   = pkt.get("src",   "")
        sport = int(pkt.get("sport", 0))
        dst   = pkt.get("dst",   "")
        dport = int(pkt.get("dport", 0))
        proto = pkt.get("proto", "IP").upper()

        rec: dict = {
            "timestamp":  _eve_ts_now(),
            "event_type": event_type,
            "flow_id":    _eve_flow_id(src, sport, dst, dport, proto),
            "src_ip":     src,
            "src_port":   sport,
            "dest_ip":    dst,
            "dest_port":  dport,
            "proto":      proto,
        }
        if pkt.get("tcp_flags"):
            rec["tcp_flags"] = pkt["tcp_flags"]
        if pkt.get("size"):
            rec["pkt_len"] = pkt["size"]
        if pkt.get("blocked"):
            rec["blocked_source"] = True

        rec.update(payload_metadata(pkt.get("payload", "")))
        return rec

    @staticmethod
    def _alert_sec(alert: dict) -> dict:
        """Build the Suricata-style alert sub-object."""
        sev_str = alert.get("sev", "MEDIUM").upper()
        action  = alert.get("action", "MONITOR")
        sec: dict = {
            "signature_id":    int(alert.get("sid", 0)),
            "signature":       alert.get("msg", ""),
            "category":        alert.get("cat", ""),
            "severity":        _EVE_SEV_MAP.get(sev_str, 3),
            "severity_label":  sev_str,
            "action":          _EVE_ACT_MAP.get(action, "allowed"),
            "action_label":    action,
            "threat_score":    round(float(alert.get("threat_score", 0.0)), 1),
            "risk_level":      alert.get("risk_level", "LOW"),
        }
        if alert.get("correlation"):
            sec["correlation"] = alert["correlation"]
        return sec


# Module-level singleton — import and use directly
eve_log = EveLogger()


# ══════════════════════════════════════════════════════════════════════════════
#  SIGNATURES & DETECTION ENGINE — imported from signatures_improved.py
#  (Drop-in replacement: all constants, rules, and DetectionEngine live there)
# ══════════════════════════════════════════════════════════════════════════════
# ── Geo Intelligence module (drop-in, same folder as app.py) ──────────────────
try:
    from network.geo_intelligence import build_geo_intel
    GEO_OK = True
except ImportError as _geo_import_exc:
    GEO_OK = False
    log.warning("Geo Intelligence import failed — Geo Intel disabled: %s",
                _geo_import_exc)

from detection.signatures_improved import (
    SCORE_ALERT, SCORE_TEMP_BLOCK, SCORE_PERM_BLOCK,
    TEMP_BLOCK_SECS, DECAY_INTERVAL, DECAY_RATE,
    SCORE_WEIGHTS, CORRELATION_RULES,
    SIGNATURES, THRESHOLD_SIGS,
    IPProfile,          # dataclass used by ResponseEngine/Database
    DetectionEngine,    # replaces the class that was defined here
)

# ── Severity / category colour maps (used by Qt detail pane & dashboard) ──────
# Kept from legacy main.py — safe to reference from any UI or logging code.
SEV_COLORS: dict[str, str] = {
    "CRITICAL": "#ff0040",
    "HIGH":     "#ff4444",
    "MEDIUM":   "#ffaa00",
    "LOW":      "#00cc88",
    "INFO":     "#00aaff",
}
CAT_COLORS: dict[str, str] = {
    "SQLi":         "#ff4444",
    "XSS":          "#ffaa00",
    "CMDi":         "#cc44ff",
    "DirTraversal": "#00aaff",
    "DoS":          "#00cc88",
    "BruteForce":   "#ff8800",
    "PortScan":     "#58a6ff",
    "C2":           "#ff0040",
}


# ════════

# ══════════════════════════════════════════════════════════════════════════════
#  HTTP PARSER
# ══════════════════════════════════════════════════════════════════════════════
class HTTPParser:
    _RE = re.compile(
        r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT|DEBUG|TRACK)"
        r"\s+(\S+)\s+HTTP/[\d.]+\r?\n", re.IGNORECASE)

    @classmethod
    def parse(cls, payload: str) -> Optional[dict]:
        if not payload:
            return None
        m = cls._RE.match(payload)
        if not m:
            return None
        result = {"method": m.group(1).upper(), "path": m.group(2),
                  "user_agent": "", "host": "", "body": "", "headers": {}}
        lines = payload.split("\n")
        body_start = 0
        for i, line in enumerate(lines[1:], 1):
            line = line.strip()
            if not line:
                body_start = i + 1
                break
            if ":" in line:
                k, _, v = line.partition(":")
                k = k.strip().lower()
                result["headers"][k] = v.strip()
                if k == "user-agent": result["user_agent"] = v.strip()
                if k == "host":       result["host"]       = v.strip()
        if body_start:
            result["body"] = "\n".join(lines[body_start:])
        return result

    @classmethod
    def anomaly(cls, h: dict) -> Optional[str]:
        if h["method"] in {"TRACE", "TRACK", "DEBUG"}:
            return f"Non-standard HTTP method: {h['method']}"
        if len(h.get("user_agent", "")) > 512:
            return "Oversized User-Agent"
        if not h.get("user_agent") and h["method"] in {"GET", "POST"}:
            return "Missing User-Agent (scanner/bot)"
        if len(h["path"]) > 2048:
            return "Abnormally long URL path"
        return None


# ══════════════════════════════════════════════════════════════════════════════
#  DETECTION ENGINE  (drop-in replacement)
# ══════════════════════════════════════════════════════════════════════════════
# IPProfile and DetectionEngine are imported from signatures_improved above.




# ══════════════════════════════════════════════════════════════════════════════
#  DATABASE  — thread-safe SQLite
# ══════════════════════════════════════════════════════════════════════════════
class Database:
    SCHEMA_VERSION = 1

    def __init__(self, db_path: str = "logs/ipds.db"):
        self._lock = Lock()
        self.db_path = os.fspath(db_path)
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        current_version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if current_version > self.SCHEMA_VERSION:
            self.conn.close()
            raise RuntimeError(
                f"Database schema version {current_version} is newer than "
                f"this application supports ({self.SCHEMA_VERSION})."
            )
        if os.name == "posix":
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass
        with self._lock:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS alerts(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT, src TEXT, dst TEXT, proto TEXT, dport INTEGER,
                    sid TEXT, msg TEXT, sev TEXT, cat TEXT,
                    score REAL DEFAULT 0, action TEXT, payload TEXT, http_path TEXT);
                CREATE TABLE IF NOT EXISTS blocked(
                    ip TEXT PRIMARY KEY, reason TEXT, ts TEXT, btype TEXT DEFAULT 'AUTO');
                CREATE TABLE IF NOT EXISTS packets(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT, src_ip TEXT, dst_ip TEXT,
                    protocol TEXT, src_port INTEGER, dst_port INTEGER,
                    payload TEXT, matched_sid TEXT, severity TEXT);
                CREATE INDEX IF NOT EXISTS idx_alerts_src ON alerts(src);
                CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src_ip);
            """)
            # ── Migrate existing DB: add columns that may be missing ──────────
            existing_cols = {
                row[1] for row in
                self.conn.execute("PRAGMA table_info(alerts)").fetchall()
            }
            for col, defn in [("score",        "REAL    DEFAULT 0"),
                               ("action",       "TEXT    DEFAULT ''"),
                               ("payload",      "TEXT    DEFAULT ''"),
                               ("http_path",    "TEXT    DEFAULT ''"),
                               ("threat_score", "INTEGER DEFAULT 0"),
                               ("correlation",  "TEXT    DEFAULT ''")]:
                if col not in existing_cols:
                    self.conn.execute(
                        f"ALTER TABLE alerts ADD COLUMN {col} {defn}")
            self.conn.execute(f"PRAGMA user_version={self.SCHEMA_VERSION}")
            self.conn.commit()

    def close(self):
        """Commit pending writes and close the SQLite connection."""
        with self._lock:
            if self.conn is not None:
                self.conn.commit()
                self.conn.close()
                self.conn = None

    def save_packet(self, p: dict):
        """Persist packet metadata and a payload fingerprint, never raw content.

        Raw payloads are used only in memory by the detection pipeline. Stored
        records retain the payload byte count and SHA-256 fingerprint only.
        """
        with self._lock:
            self.conn.execute(
                "INSERT INTO packets"
                "(timestamp,src_ip,dst_ip,protocol,src_port,dst_port,"
                "payload,matched_sid,severity) VALUES(?,?,?,?,?,?,?,?,?)",
                (p.get("time", ""), p.get("src", ""), p.get("dst", ""),
                 p.get("proto", ""),
                 p.get("sport", 0), p.get("dport", 0),
                 payload_storage_marker(p.get("payload", "")),
                 p.get("sid", ""), p.get("sev", "")))
            self.conn.commit()

    def save_alert(self, p: dict, a: dict):
        http_path = safe_http_path(a.get("http", {}).get("path", "") if a.get("http") else "")
        threat_score = int(round(a.get("threat_score", 0)))
        correlation  = json.dumps(a.get("correlation", "")) if a.get("correlation") else ""
        log.debug("save_alert | src=%s | sid=%s | threat_score=%d | correlation=%r",
                  p.get("src"), a.get("sid"), threat_score, correlation)
        with self._lock:
            self.conn.execute(
                "INSERT INTO alerts(ts,src,dst,proto,dport,sid,msg,sev,cat,"
                "score,action,payload,http_path,threat_score,correlation) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (p.get("time",""), p.get("src",""), p.get("dst",""), p.get("proto",""),
                 p.get("dport",0), a.get("sid",""), a.get("msg",""),
                 a.get("sev",""), a.get("cat",""),
                 round(a.get("threat_score",0),1), a.get("action",""),
                 payload_storage_marker(p.get("payload", "")), http_path,
                 threat_score, correlation))
            self.conn.commit()
        log.warning(json.dumps({
            "event":"ALERT","sid":a.get("sid"),"msg":a.get("msg"),
            "cat":a.get("cat"),"sev":a.get("sev"),"src":p.get("src"),
            "threat_score":threat_score,"correlation":correlation,
            "action":a.get("action")}))

    def block(self, ip, reason, btype="AUTO"):
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO blocked VALUES(?,?,?,?)",
                (ip, reason,
                 datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                 btype))
            self.conn.commit()

    def unblock(self, ip):
        with self._lock:
            self.conn.execute("DELETE FROM blocked WHERE ip=?", (ip,))
            self.conn.commit()

    def get_blocked(self):
        with self._lock:
            return self.conn.execute("SELECT ip,reason,ts FROM blocked").fetchall()

    def get_top_attackers(self, n=10):
        with self._lock:
            return self.conn.execute(
                "SELECT src,COUNT(*) c,MAX(score) s FROM alerts "
                "GROUP BY src ORDER BY c DESC LIMIT ?", (n,)).fetchall()

    def get_cat_counts(self):
        with self._lock:
            return self.conn.execute(
                "SELECT cat,COUNT(*) FROM alerts GROUP BY cat ORDER BY 2 DESC").fetchall()

    def export_csv(self, path="logs/alerts_export.csv"):
        with self._lock:
            rows = self.conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id","ts","src","dst","proto","dport","sid","msg",
                        "sev","cat","score","action","payload","http_path"])
            w.writerows(rows)
        return path


# ══════════════════════════════════════════════════════════════════════════════
#  RATE LIMITER — token bucket per IP
# ══════════════════════════════════════════════════════════════════════════════
class RateLimiter:
    BUCKET = 20   # max tokens
    REFILL = 5    # tokens/second

    def __init__(self):
        self._b:    dict = {}
        self._lock  = Lock()

    def allow(self, ip: str) -> bool:
        with self._lock:
            now = time.time()
            if ip not in self._b:
                self._b[ip] = {"t": self.BUCKET, "ts": now}
            b = self._b[ip]
            b["t"] = min(self.BUCKET, b["t"] + (now - b["ts"]) * self.REFILL)
            b["ts"] = now
            if b["t"] >= 1:
                b["t"] -= 1
                return True
            return False

    def cleanup(self):
        with self._lock:
            now   = time.time()
            stale = [ip for ip, b in self._b.items() if now - b["ts"] > 60]
            for ip in stale:
                del self._b[ip]


# Firewall command execution is isolated in altron.firewall.IPBlocker.

# ══════════════════════════════════════════════════════════════════════════════
#  RESPONSE ENGINE — strike system + temp/perm blocks + whitelist
# ══════════════════════════════════════════════════════════════════════════════
class ResponseEngine:
    STRIKE_TEMP = 2
    STRIKE_PERM = 4

    _DEFAULT_WHITELIST = ["127.0.0.0/8", "169.254.0.0/16"]

    def __init__(self, db: Database, on_block=None, on_unblock=None,
                 protected_networks=None):
        self._db         = db
        if callable(protected_networks):
            self._protected_networks = protected_networks
        elif protected_networks is None:
            self._protected_networks = lambda: AltronPolicy.DEFAULT_PROTECTED
        else:
            configured_networks = tuple(protected_networks)
            self._protected_networks = lambda: configured_networks
        self._on_block   = on_block
        self._on_unblock = on_unblock
        self._lock       = Lock()
        self._strikes:   dict[str, int]   = {}
        self._timers:    dict[str, Timer] = {}
        self._blocked:   set              = set(r[0] for r in db.get_blocked())
        self._wl:        list             = []
        self._rl         = RateLimiter()

        for cidr in self._DEFAULT_WHITELIST:
            try: self._wl.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError: pass

    def respond(self, ip: str, action: str, reason: str = "",
                duration_seconds: Optional[int] = None):
        if not IPBlocker._valid(ip) or self._whitelisted(ip):
            return False
        with self._lock:
            if action in ("PERM_BLOCK", "TEMP_BLOCK"):
                return self._block(
                    ip, reason, permanent=(action == "PERM_BLOCK"),
                    duration_seconds=duration_seconds,
                )
            if action == "ALERT":
                self._strike(ip, reason)
                return True
        return False

    def manual_block(self, ip: str, reason="Manual"):
        if not IPBlocker._valid(ip) or self._whitelisted(ip):
            return False
        with self._lock:
            return self._block(ip, reason, permanent=True)

    def manual_unblock(self, ip: str):
        if not IPBlocker._valid(ip):
            return False
        with self._lock:
            return self._unblock(ip)

    def whitelist_add(self, cidr: str):
        try:
            self._wl.append(ipaddress.ip_network(cidr, strict=False))
            log.info(f"[WHITELIST] {cidr}")
        except ValueError as e:
            log.error(f"Bad whitelist entry: {e}")

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked

    def blocked_set(self) -> set:
        return set(self._blocked)

    def rate_limiter(self) -> RateLimiter:
        return self._rl

    def _block(self, ip, reason, permanent, duration_seconds: Optional[int] = None):
        # Final enforcement guard: no caller (including strike/manual paths) may
        # block an address inside a protected network.
        if self._whitelisted(ip):
            log.warning("[PROTECTION] Refusing to block protected address %s", ip)
            return False
        if ip in self._blocked:
            return False
        # Do not record an IP as blocked unless the OS adapter confirms that
        # the required firewall rules exist.
        if not IPBlocker.block(ip):
            log.error("[FIREWALL] Block was not applied; state remains unchanged for %s", ip)
            return False
        try:
            self._db.block(ip, reason, "PERM" if permanent else "TEMP")
        except Exception:
            if not IPBlocker.rollback_block(ip):
                log.critical("[FIREWALL] Database registration failed and firewall rollback was incomplete for %s", ip)
            log.exception("[FIREWALL] Database registration failed; rolled back newly-added rules for %s", ip)
            return False
        self._blocked.add(ip)
        # ── EVE: block event ──────────────────────────────────────────────────
        eve_log.log_block(ip, reason, permanent)
        log.warning(f"[{'PERM' if permanent else 'TEMP'} BLOCK] {ip} — {reason}")
        if self._on_block:
            self._on_block(ip, reason, not permanent)
        if not permanent:
            duration = TEMP_BLOCK_SECS if duration_seconds is None else max(60, min(3600, int(duration_seconds)))
            t = Timer(duration, self._auto_unblock, args=[ip])
            t.daemon = True
            self._timers[ip] = t
            t.start()
        return True

    def _auto_unblock(self, ip):
        with self._lock:
            unblocked = self._unblock(ip)
        if unblocked:
            log.info(f"[AUTO-UNBLOCK] {ip}")
        else:
            log.error("[AUTO-UNBLOCK] Firewall removal failed; keeping blocked state for %s", ip)

    def _unblock(self, ip):
        if ip not in self._blocked:
            return False
        if not IPBlocker.unblock(ip):
            log.error("[FIREWALL] Could not verify rule removal for %s", ip)
            return False
        try:
            self._db.unblock(ip)
        except Exception:
            # Restore firewall protection if the database could not be updated.
            if not IPBlocker.block(ip):
                log.critical("[FIREWALL] Database unblock failed and firewall restoration also failed for %s", ip)
            log.exception("[FIREWALL] Database unblock failed; attempted to restore block for %s", ip)
            return False
        self._blocked.discard(ip)
        t = self._timers.pop(ip, None)
        if t:
            t.cancel()
        if self._on_unblock:
            self._on_unblock(ip)
        return True

    def _strike(self, ip, reason):
        if self._whitelisted(ip):
            return
        self._strikes[ip] = self._strikes.get(ip, 0) + 1
        n = self._strikes[ip]
        if n >= self.STRIKE_PERM:
            self._block(ip, f"Strike {n}: {reason}", permanent=True)
        elif n >= self.STRIKE_TEMP:
            self._block(ip, f"Strike {n}: {reason}", permanent=False)
        else:
            log.warning(f"[STRIKE {n}] {ip} — {reason}")

    def _whitelisted(self, ip: str) -> bool:
        """Protect non-global addresses, operator allowlists and ULTRON networks.

        Invalid addresses and failures reading the policy fail closed: they are
        never considered safe candidates for a firewall block.
        """
        if not is_public_unicast_address(ip):
            return True
        try:
            configured = self._protected_networks()
        except Exception as exc:
            log.error("[PROTECTION] Could not load protected networks: %s", exc)
            return True
        networks = list(configured or ())
        networks.extend(str(network) for network in self._wl)
        return is_protected_address(ip, networks, fail_closed=True)


# ══════════════════════════════════════════════════════════════════════════════
#  METRICS TRACKER — in-memory counters (no DB hit per packet)
# ══════════════════════════════════════════════════════════════════════════════
class MetricsTracker:
    WIN = 5  # seconds for rate calculation

    def __init__(self):
        self._lock       = Lock()
        self.pkt_total   = 0
        self.alert_total = 0
        self.blocked_cnt = 0
        self._pkt_ts:    deque = deque()
        self._alert_ts:  deque = deque()
        self.proto       = Counter()
        self.cats        = Counter()
        self.sevs        = Counter()
        self.top_ips     = Counter()
        self.start       = time.time()

    def on_packet(self, pkt):
        with self._lock:
            self.pkt_total += 1
            self.proto[pkt.get("proto","?")] += 1
            now = time.time()
            self._pkt_ts.append(now)
            while self._pkt_ts and now - self._pkt_ts[0] > self.WIN:
                self._pkt_ts.popleft()

    def on_alert(self, a, src_ip: str = ""):
        with self._lock:
            self.alert_total += 1
            self.cats[a.get("cat","?")] += 1
            self.sevs[a.get("sev","?")] += 1
            # src lives on the packet dict; accept it via src_ip kwarg
            # or fall back to the alert's own "src" field
            ip = src_ip or a.get("src","?")
            self.top_ips[ip] += 1
            now = time.time()
            self._alert_ts.append(now)
            while self._alert_ts and now - self._alert_ts[0] > self.WIN:
                self._alert_ts.popleft()

    def on_block(self):
        with self._lock: self.blocked_cnt += 1

    def on_unblock(self):
        with self._lock: self.blocked_cnt = max(0, self.blocked_cnt - 1)

    def snap(self) -> dict:
        with self._lock:
            now = time.time()
            pps = len([t for t in self._pkt_ts   if now-t<=self.WIN]) / self.WIN
            aps = len([t for t in self._alert_ts  if now-t<=self.WIN]) / self.WIN
            up  = int(now - self.start)
            return {
                "pkt_total":   self.pkt_total,
                "alert_total": self.alert_total,
                "blocked_cnt": self.blocked_cnt,
                "pps":   round(pps, 1),
                "aps":   round(aps, 2),
                "uptime": up,
                "proto": dict(self.proto.most_common(5)),
                "cats":  dict(self.cats.most_common(8)),
                "sevs":  dict(self.sevs),
                "top_ips": dict(self.top_ips.most_common(10)),
            }


# ══════════════════════════════════════════════════════════════════════════════
#  CAPTURE WORKER  — BPF-filtered Scapy sniff in background QThread
# ══════════════════════════════════════════════════════════════════════════════
# BPF runs in the kernel/Npcap driver — filters non-IP and loopback BEFORE Python
BPF_FILTER = "ip and not host 127.0.0.1 and not (src net 224.0.0.0/4)"


class Signals(QObject):
    packet = pyqtSignal(dict)
    alert  = pyqtSignal(dict, list)   # pkt, list[alert_dict]
    error  = pyqtSignal(str)


class CaptureWorker(QThread):
    STATS_EVERY = 200   # emit stats every N packets

    def __init__(self, iface: str, engine: DetectionEngine, blocked: set, ip_tracker=None):
        super().__init__()
        self.iface = iface
        self.engine = engine
        self.blocked = blocked
        self.signals = Signals()
        self._stop = Event()
        self._n = 0
        self._ip_tracker = ip_tracker
        self._capture_process = None
        self._process_lock = Lock()

    def stop(self):
        self._stop.set()
        with self._process_lock:
            proc = self._capture_process
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass

    def run(self):
        if not SCAPY_OK:
            message = "Scapy is not installed. Run: pip install scapy"
            if platform.system() == "Windows":
                message += "\nInstall Npcap with WinPcap compatibility mode."
            self.signals.error.emit(message)
            return

        try:
            if platform.system() == "Linux":
                self._run_linux_dumpcap()
            else:
                sniff(
                    iface=self.iface,
                    filter=BPF_FILTER,
                    prn=self._handle,
                    store=False,
                    stop_filter=lambda _: self._stop.is_set()
                )
        except Exception as exc:
            if not self._stop.is_set():
                if platform.system() == "Linux":
                    detail = (
                        "Check that dumpcap is installed and your user "
                        "has packet-capture permissions."
                    )
                else:
                    detail = (
                        "Check Npcap, Administrator permissions, "
                        "and the selected network interface."
                    )
                self.signals.error.emit(
                    f"Capture failed on '{self.iface}':\n{exc}\n\n{detail}"
                )

    def _run_linux_dumpcap(self):
        if PcapNgReader is None:
            raise RuntimeError("Scapy PCAPNG reader is unavailable.")
        if self._stop.is_set():
            return

        command = [
            "dumpcap", "-q",
            "-i", self.iface,
            "-f", BPF_FILTER,
            "-w", "-"
        ]

        proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0
        )

        with self._process_lock:
            self._capture_process = proc
            if self._stop.is_set() and proc.poll() is None:
                proc.terminate()

        reader = None
        reader_error = []

        try:
            if proc.stdout is None:
                raise RuntimeError("dumpcap packet stream unavailable.")

            reader = PcapNgReader(proc.stdout)

            # Read packets on a helper thread. stop() terminates dumpcap,
            # causing EOF and allowing this thread to finish.
            def consume_packets():
                try:
                    while not self._stop.is_set():
                        try:
                            packet = reader.read_packet()
                        except EOFError:
                            break
                        if packet is None:
                            break
                        self._handle(packet)
                except Exception as exc:
                    reader_error.append(exc)

            consumer = Thread(
                target=consume_packets,
                name="AI-IPDS-PCAPNG-Reader",
                daemon=True
            )
            consumer.start()

            while consumer.is_alive():
                consumer.join(timeout=0.2)
                if self._stop.is_set() and proc.poll() is None:
                    proc.terminate()

            if reader_error and not self._stop.is_set():
                raise reader_error[0]

        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)

            if reader is not None:
                try:
                    reader.close()
                except Exception:
                    pass

            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass

            stderr_text = ""
            if proc.stderr is not None:
                stderr_text = proc.stderr.read().decode(
                    "utf-8", errors="replace"
                ).strip()
                proc.stderr.close()

            with self._process_lock:
                if self._capture_process is proc:
                    self._capture_process = None

        if proc.returncode not in (0, -15) and not self._stop.is_set():
            raise RuntimeError(
                stderr_text or
                f"dumpcap exited with status {proc.returncode}"
            )

    def _handle(self, raw):
        if IP not in raw: return
        self._n += 1

        ip_l  = raw[IP]
        proto = ("TCP" if TCP in raw else "UDP" if UDP in raw
                 else "ICMP" if ICMP in raw else "IP")
        dport = (raw[TCP].dport if TCP in raw else
                 raw[UDP].dport if UDP in raw else 0)
        sport = (raw[TCP].sport if TCP in raw else
                 raw[UDP].sport if UDP in raw else 0)
        flags = ""
        if TCP in raw:
            mapping = {0x02:"S",0x10:"A",0x01:"F",0x04:"R",0x08:"P"}
            flags   = "-".join(v for k,v in mapping.items() if int(raw[TCP].flags)&k)

        payload = ""
        if Raw in raw:
            try:    payload = raw[Raw].load.decode("utf-8", errors="replace")
            except: payload = repr(raw[Raw].load)[:200]

        pkt = {
            "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
            "src":  ip_l.src, "dst": ip_l.dst,
            "proto": proto, "dport": dport, "sport": sport,
            "tcp_flags": flags, "payload": payload,
            "size": len(raw), "blocked": ip_l.src in self.blocked,
        }

        # ── Geo Intelligence: track every packet (src + dst) ───────────────────
        if self._ip_tracker:
            try:
                self._ip_tracker.on_packet(pkt["src"], pkt["dst"])
                if self._n % 500 == 0:   # log every 500 packets to avoid spam
                    log.debug(
                        f"[GeoTrack] on_packet called — "
                        f"src={pkt['src']} dst={pkt['dst']} "
                        f"(total packets seen: {self._n})"
                    )
            except Exception as exc:
                log.error(f"[GeoTrack] on_packet error for "
                          f"{pkt['src']}→{pkt['dst']}: {exc}")
        else:
            if self._n == 1:
                log.warning("[GeoTrack] ip_tracker is None — geo tracking disabled")

        # ── EVE: traffic event for every packet ───────────────────────────────
        eve_log.log_traffic(pkt)

        if not pkt["blocked"]:
            alerts = self.engine.process(pkt)
            if alerts:
                # ── EVE: one alert event per matched rule ─────────────────────
                eve_log.log_alerts(pkt, alerts)
                # Attach first alert summary to pkt for live-feed colouring
                pkt["alert_msg"]  = alerts[0]["msg"]
                pkt["sev"]        = alerts[0]["sev"]
                pkt["threat_score"] = alerts[0]["threat_score"]
                self.signals.alert.emit(pkt, alerts)
        else:
            pkt["alert_msg"] = "BLOCKED SOURCE"
            pkt["sev"]       = "BLOCKED"

        self.signals.packet.emit(pkt)


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN WINDOW
# ══════════════════════════════════════════════════════════════════════════════
class SentinelSignals(QObject):
    result = pyqtSignal(dict)
    progress = pyqtSignal(dict)


class AltronTaskSignals(QObject):
    result = pyqtSignal(dict)


class IPDSWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self._startup_t0 = time.perf_counter()
        log.info("[StartupTiming] Window initialization started")
        self.setWindowTitle("IPDS Pro — Intrusion Prevention & Detection System")
        self.setMinimumSize(1300, 820)
        self._palette()

        # Core modules
        self.db       = Database()
        log.info("[StartupTiming] Database initialized: %.3fs", time.perf_counter() - self._startup_t0)
        self.engine   = DetectionEngine()
        log.info("[StartupTiming] Detection engine initialized: %.3fs", time.perf_counter() - self._startup_t0)
        self.metrics  = MetricsTracker()
        self.sentinel_settings = SentinelSettings()
        self.altron_policy = AltronPolicy()
        self.altron_brain = AltronBrain(self.altron_policy)
        self.altron_detection_engineering = DetectionEngineeringRegistry()
        self.altron_rule_drafter = DetectionRuleDrafter(self.sentinel_settings.get)
        self.altron_rule_deployment = RuleDeploymentService(
            self.altron_detection_engineering, self.sentinel_settings.get)
        self.altron_honeypot = HoneyPortManager()
        self.altron_evidence = EvidenceVault()
        self.altron_protection = ProtectionPlanner()
        self.altron_threat_intel = ThreatIntelStore()
        self.altron_pcap_analyzer = PcapAnalyzer(self.altron_evidence.root)
        self.altron_host_intel = HostTelemetryCollector()
        self.altron_endpoint_store = EndpointEventStore()
        self.altron_integrity_monitor = FileIntegrityMonitor.from_config(
            self.altron_endpoint_store, "config/ultron_integrity_roots.json")
        self.altron_endpoint_intel = EndpointIntelligence(
            self.altron_host_intel, self.altron_endpoint_store, self.altron_integrity_monitor)
        self.altron_endpoint_adapter = EndpointTelemetryAdapter(
            self.altron_endpoint_intel, self.altron_brain)
        self.altron_endpoint_worker = EndpointTelemetryWorker(
            self.altron_endpoint_adapter, interval_seconds=30)
        self.altron_threat_provider = VirusTotalProvider()
        self.altron_redteam_scope = RedTeamScope(self.altron_policy.get().get("redteam_scope", []))
        self.altron_redteam = PassiveWebAssessment(self.altron_redteam_scope)
        self.altron_assistant = AltronTaskAssistant(
            self.sentinel_settings.get, self.altron_brain, self.altron_evidence,
            self.altron_threat_intel, self.altron_redteam_scope, self.altron_protection,
            pcap_analyzer=self.altron_pcap_analyzer, host_intel=self.altron_host_intel,
            threat_provider=self.altron_threat_provider,
            endpoint_intel=self.altron_endpoint_intel)

        def _agent_live_lookup(args):
            request_text = getattr(self, "_altron_active_task_request", "").lower()
            explicit = any(term in request_text for term in (
                "virustotal", "live threat", "live lookup", "external reputation",
                "online reputation", "check reputation online",
            ))
            if not explicit:
                raise ValueError("External reputation lookup requires an explicit operator request.")
            return self.altron_threat_provider.lookup(args["indicator"])

        def _agent_protection_plan(args):
            proposal = self.altron_protection.propose(
                args["domain"], args.get("reason", "ULTRON agent assessment"))
            return {"domain": proposal.domain, "action": proposal.action,
                    "approval_required": proposal.approval_required,
                    "reversible": proposal.reversible, "reason": proposal.reason,
                    "execution": "plan_only_no_system_change"}

        def _agent_file_integrity_scan(args):
            request_text = getattr(self, "_altron_active_task_request", "").lower()
            explicit = any(term in request_text for term in (
                "file integrity", "integrity scan", "hash files", "verify file integrity",
            ))
            if not explicit:
                raise ValueError("File-integrity scans require an explicit operator request.")
            paths = args["paths"]
            if isinstance(paths, str):
                paths = [paths]
            return self.altron_endpoint_intel.scan_files(
                paths, args.get("max_files", 500), args.get("max_file_bytes", 10000000),
                args.get("max_total_bytes", 100000000))

        def _agent_intelligence_overview(args):
            view = str(args.get("view", "graph")).lower()
            if view == "graph":
                return self.altron_brain.knowledge_graph_snapshot(args.get("limit", 80))
            if view == "learning_proposals":
                return self.altron_brain.learning_proposals(args.get("minimum_samples", 5))
            if view == "proposals":
                return self.altron_brain.list_learning_proposals(args.get("limit", 50), args.get("status"))
            if view == "evidence":
                return self.altron_brain.list_evidence_references(args["incident_id"], args.get("limit", 50))
            if view == "case_memory":
                return self.altron_brain.search_case_memory(
                    args.get("query", ""), args.get("verdict"), args.get("limit", 20))
            if view == "status":
                return self.altron_brain.status().get("intelligence_foundation", {})
            raise ValueError("Choose graph, learning_proposals or status.")

        self.altron_agent = UltronMultiAgentOrchestrator(self.sentinel_settings.get, [
            AgentTool("get_capabilities", "Read ULTRON capabilities and current incident counters.",
                      lambda args: self.altron_brain.status()),
            AgentTool("list_recent_incidents", "List recent persisted incidents or run bounded read-only threat hunting when query is supplied.",
                      lambda args: self.altron_brain.threat_hunt(
                          args["query"], limit=args.get("limit", 50))
                      if args.get("query") else self.altron_brain.list_incidents(
                          limit=args.get("limit", 10), status=args.get("status")),
                      optional=("limit", "status", "query")),
            AgentTool("inspect_incident", "Read one persisted incident by its ID.",
                      lambda args: self.altron_brain.get_incident(args["incident_id"]),
                      required=("incident_id",)),
            AgentTool("investigate_incident", "Run deterministic evidence-led triage for one incident.",
                      lambda args: self.altron_brain.investigate(args["incident_id"]),
                      required=("incident_id",)),
            AgentTool("lookup_indicator", "Look up an indicator in the local IOC database; unknown remains unknown.",
                      lambda args: self.altron_threat_intel.lookup(args["indicator"]),
                      required=("indicator",)),
            AgentTool("lookup_indicator_live", "Only after an explicit operator request, query VirusTotal for a validated indicator; submitted indicators are shared with the provider.",
                      _agent_live_lookup, required=("indicator",)),
            AgentTool("analyze_pcap", "Analyze an existing evidence-root PCAP/PCAPNG file using bounded metadata-only parsing.",
                      lambda args: self.altron_pcap_analyzer.analyze(args["filename"]),
                      required=("filename",)),
            AgentTool("host_snapshot", "Collect a bounded read-only process and memory inventory without command lines or credentials.",
                      lambda args: self.altron_host_intel.collect_snapshot(args.get("limit", 100)),
                      optional=("limit",)),
            AgentTool("host_process_delta", "Compare the current bounded process inventory with the previous in-memory snapshot; analysis only.",
                      lambda args: self.altron_host_intel.collect_process_delta(args.get("limit", 100)),
                      optional=("limit",)),
            AgentTool("endpoint_process_scan", "Persist process start, exit and status observations only when consecutive complete host snapshots are available.",
                      lambda args: self.altron_endpoint_intel.scan_processes(args.get("limit", 250)),
                      optional=("limit",)),
            AgentTool("endpoint_network_snapshot", "Collect bounded read-only TCP/UDP socket metadata; no payloads or host changes.",
                      lambda args: self.altron_endpoint_intel.network_snapshot(args.get("limit", 250)),
                      optional=("limit",)),
            AgentTool("file_integrity_scan", "Only after an explicit operator request, hash requested relative paths under configured integrity roots; never reads file contents into model context.",
                      _agent_file_integrity_scan,
                      required=("paths",), optional=("max_files", "max_file_bytes", "max_total_bytes")),
            AgentTool("endpoint_history", "Read bounded persistent endpoint process and file-integrity event history.",
                      lambda args: self.altron_endpoint_intel.history(args.get("limit", 100), args.get("event_type")),
                      optional=("limit", "event_type")),
            AgentTool("intelligence_overview", "Read the bounded provenance-aware SOC knowledge graph or analyst-reviewed offline learning proposals.",
                      _agent_intelligence_overview,
                      optional=("view", "limit", "minimum_samples", "status", "incident_id", "query", "verdict")),
            AgentTool("critique_investigation", "Run deterministic evidence-linkage and uncertainty checks for a persisted incident investigation.",
                      lambda args: self.altron_brain.critique_investigation(args["incident_id"]),
                      required=("incident_id",)),
            AgentTool("propose_protection", "Return a protection proposal only; never execute a response.",
                      _agent_protection_plan, required=("domain",), optional=("reason",)),
        ])
        self._altron_task_signals = AltronTaskSignals(self)
        self._altron_task_signals.result.connect(self._on_altron_task_result)
        self._altron_latest_incident = None
        self._altron_task_lock = Lock()
        self._altron_task_running = False
        self._altron_pending_incidents = []
        self._altron_incident_lock = Lock()
        self._sentinel_signals = SentinelSignals(self)
        self._sentinel_signals.result.connect(self._on_sentinel_result)
        self._sentinel_signals.progress.connect(self._on_sentinel_progress)
        self.sentinel_agents = SentinelAgentOrchestrator(
            self.sentinel_settings.get,
            result_callback=self._sentinel_signals.result.emit,
            progress_callback=self._sentinel_signals.progress.emit,
        )
        self.response = ResponseEngine(
            self.db,
            on_block=self._on_block_cb,
            on_unblock=self._on_unblock_cb,
            protected_networks=lambda: self.altron_policy.get().get("protected_ips", []),
        )
        self.altron_approvals = ActionApprovalService(
            self.altron_brain, self.altron_policy,
            lambda ip, reason, duration: self.response.respond(
                ip, "TEMP_BLOCK", reason, duration_seconds=duration),
            self.response.is_blocked,
        )

        log.info("[StartupTiming] Core modules initialized: %.3fs", time.perf_counter() - self._startup_t0)

        # ── Geo Intelligence ──────────────────────────────────────────────────────
        if GEO_OK:
            # Search for GeoLite2 databases — geoip/ subdirectory is canonical
            def _find_mmdb(name: str) -> Optional[str]:
                """Search common locations for *name*.mmdb.

                Returns the first existing absolute path, or None if the
                file cannot be found anywhere.  Passing None to build_geo_intel
                is correct — GeoEngine will disable that lookup gracefully
                rather than logging a misleading "not found at <fake path>".
                """
                # Resolve the directory that contains app.py itself, with a
                # safe fallback in case __file__ is unavailable (e.g. frozen).
                try:
                    script_dir = os.path.dirname(os.path.abspath(__file__))
                except (NameError, TypeError):
                    script_dir = os.getcwd()

                cwd = os.getcwd()

                candidates = [
                    # ── Canonical location (geoip/ sub-dir next to app.py) ──
                    os.path.join(script_dir, "geoip", name),
                    # ── CWD-relative (works when launched from project root) ─
                    os.path.join(cwd, "geoip", name),
                    # ── Flat layout — file next to app.py ──────────────────
                    os.path.join(script_dir, name),
                    # ── Flat layout — file in CWD ──────────────────────────
                    os.path.join(cwd, name),
                    # ── Legacy / alternate locations ──────────────────────
                    os.path.join(os.path.expanduser("~"), name),
                    os.path.join(os.path.expanduser("~"), "GeoLite2", name),
                    os.path.join(cwd, "GeoLite2", name),
                    os.path.join(cwd, "data", name),
                    os.path.join(script_dir, "GeoLite2", name),
                    os.path.join(script_dir, "data", name),
                ]

                seen: set = set()
                for p in candidates:
                    p = os.path.normpath(p)
                    if p in seen:
                        continue
                    seen.add(p)
                    if os.path.isfile(p):
                        log.info("[GeoInit] Found %s at: %s", name, p)
                        return p

                log.warning(
                    "[GeoInit] %s not found in any of these locations:\n  %s\n"
                    "  Geo country/city lookups will be disabled for this DB.\n"
                    "  Download from https://dev.maxmind.com/geoip/geolite2-free-geolocation-data"
                    "  and place in geoip/%s next to app.py.",
                    name,
                    "\n  ".join(sorted(seen)),
                    name,
                )
                return None   # ← None, NOT a fake path

            try:
                city_path = _find_mmdb("GeoLite2-City.mmdb")
                asn_path  = _find_mmdb("GeoLite2-ASN.mmdb")
                self.geo_engine, self.geo_db, self.ip_tracker = build_geo_intel(
                    city_db_path=city_path,
                    asn_db_path=asn_path,
                    db_path="logs/ipds.db",
                    flush_interval=5.0,
                )
                log.info(
                    "[GeoInit] Geo Intelligence initialized "
                    "(city=%s asn=%s)",
                    city_path, asn_path)
            except Exception as _geo_exc:
                log.error("[GeoInit] build_geo_intel failed: %s", _geo_exc,
                          exc_info=True)
                self.geo_engine = self.geo_db = self.ip_tracker = None
        else:
            self.geo_engine = self.geo_db = self.ip_tracker = None

        log.info("[StartupTiming] Geo initialization finished: %.3fs", time.perf_counter() - self._startup_t0)

        self.worker   = None
        self.ips_mode = False
        self.iface_map = {}
        self._page_loaded = False   # guard: sysmon tick only fires after page ready

        # UI update buffers — always initialized here so _on_packet/_on_alerts
        # can safely append even if the page hasn't finished loading yet.
        self._buf_alerts:  list = []
        self._buf_flows:   list = []
        self._buf_threats: list = []   # threat profile updates → renderThreatScores
        self._buf_corrs:   list = []   # correlation events    → renderCorrelations
        self._buf_globe_threats: list = []  # verified GeoIP threat events → 3D globe
        self._flush_timer:  QTimer | None = None  # started in _page_ready

        self._build_ui()
        log.info("[StartupTiming] UI/WebEngine initialized: %.3fs", time.perf_counter() - self._startup_t0)
        self._load_interfaces()
        log.info("[StartupTiming] Interfaces loaded: %.3fs", time.perf_counter() - self._startup_t0)
        self._setup_tray()
        log.info("[StartupTiming] System tray initialized: %.3fs", time.perf_counter() - self._startup_t0)
        QTimer(self, timeout=self._tick,               interval=1000).start()
        QTimer(self, timeout=self._tick_top_ips,       interval=5000).start()
        QTimer(self, timeout=self._tick_sysmon,        interval=1500).start()
        QTimer(self, timeout=self._tick_blocked_sync,  interval=5000).start()
        QTimer(self, timeout=self.response.rate_limiter().cleanup, interval=60000).start()
        log.info("[StartupTiming] Window initialization complete: %.3fs", time.perf_counter() - self._startup_t0)

    def _palette(self):
        p = QPalette()
        p.setColor(QPalette.ColorRole.Window,     QColor("#030712"))
        p.setColor(QPalette.ColorRole.WindowText, QColor("#e6edf3"))
        p.setColor(QPalette.ColorRole.Base,       QColor("#0d1117"))
        p.setColor(QPalette.ColorRole.Text,       QColor("#e6edf3"))
        p.setColor(QPalette.ColorRole.Button,     QColor("#21262d"))
        p.setColor(QPalette.ColorRole.ButtonText, QColor("#e6edf3"))
        QApplication.setPalette(p)

    # ── UI ────────────────────────────────────────────────────────────────────
    def _build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        v = QVBoxLayout(root)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)
        v.addWidget(self._toolbar())
        log.info("[WebTiming] Toolbar complete")

        _web_t0 = time.perf_counter()
        log.info("[WebTiming] Before QWebEngineView construction")
        self.web = QWebEngineView()
        log.info("[WebTiming] QWebEngineView constructed: %.3fs",
                 time.perf_counter() - _web_t0)
        # Developer Console is initialized only when requested.
        self.devtools_view = None
        # Avoid synchronous QWebEngineSettings access during startup.
        # On some Linux Qt WebEngine builds, self.web.settings() can block
        # before the event loop starts. Keep Qt's secure defaults and continue
        # constructing the dashboard; JavaScript remains enabled by default.
        # Keep the web view background transparent so Qt's dark palette shows
        # through before the page finishes loading (prevents white flash).
        self.web.page().setBackgroundColor(QColor("#030712"))
        log.info("[WebTiming] Settings complete")

        html_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "src", "frontend", "dashboard.html"))
        if os.path.exists(html_path):
            log.info("[WebTiming] Before dashboard load")
            self.web.load(QUrl.fromLocalFile(html_path))
            log.info("[WebTiming] After dashboard load")
            self.web.loadFinished.connect(self._page_ready)
        else:
            self.web.setHtml(
                "<body style='background:#030712;color:#ff4d6d;"
                "font-family:monospace;padding:40px'>"
                "<h2>WARNING: dashboard.html not found in same folder as app.py</h2></body>")

        v.addWidget(self.web, 1)
        log.info("[WebTiming] Web layout complete")

        self.sb = QStatusBar()
        self.sb.setStyleSheet(
            "background:#070d14;color:#484f58;"
            "border-top:1px solid #21262d;font-family:'Courier New';font-size:11px;")
        self.setStatusBar(self.sb)
        self.sb.showMessage("Ready — select interface and click START CAPTURE")

    def _toolbar(self):
        tb = QWidget()
        tb.setFixedHeight(54)
        tb.setStyleSheet("background:#070d14;border-bottom:1px solid #21262d;")
        h = QHBoxLayout(tb)
        h.setContentsMargins(16, 0, 16, 0)
        h.setSpacing(10)

        logo = QLabel("IPDS <span style='color:#58a6ff;font-size:13px'>PRO</span>")
        logo.setStyleSheet("color:#00ff9d;font-size:18px;font-weight:800;"
                           "letter-spacing:3px;font-family:'Courier New';")
        logo.setTextFormat(Qt.TextFormat.RichText)
        h.addWidget(logo)
        btn_devtools = QPushButton("Developer Console")
        btn_devtools.setStyleSheet(self._btn_style("#a78bfa"))
        btn_devtools.setToolTip("Open Chromium Developer Tools for the SOC dashboard")
        btn_devtools.clicked.connect(self._open_devtools)
        h.addWidget(btn_devtools)
        h.addWidget(self._sep())
        h.addWidget(QLabel("Interface:"))

        self.iface_combo = QComboBox()
        self.iface_combo.setStyleSheet(
            "background:#161b22;border:1px solid #21262d;color:#c9d1d9;"
            "padding:4px 10px;border-radius:4px;font-size:12px;"
            "min-width:220px;min-height:28px;")
        h.addWidget(self.iface_combo)
        h.addWidget(self._sep())

        self.btn_ips = QPushButton("IPS: OFF")
        self.btn_ips.setStyleSheet(self._btn_style("#ffaa00"))
        self.btn_ips.clicked.connect(self._toggle_ips)
        h.addWidget(self.btn_ips)

        # Whitelist button
        btn_wl = QPushButton("Whitelist IP")
        btn_wl.setStyleSheet(self._btn_style("#3fb950"))
        btn_wl.clicked.connect(self._whitelist_dialog)
        h.addWidget(btn_wl)

        # Export CSV button
        btn_exp = QPushButton("Export CSV")
        btn_exp.setStyleSheet(self._btn_style("#58a6ff"))
        btn_exp.clicked.connect(self._export_csv)
        h.addWidget(btn_exp)

        h.addStretch()

        self.lbl_status = QLabel("READY")
        self.lbl_status.setStyleSheet(
            "color:#7d8590;font-family:'Courier New';font-size:11px;"
            "padding:3px 10px;background:rgba(125,133,144,0.06);"
            "border:1px solid rgba(125,133,144,0.2);border-radius:4px;")
        h.addWidget(self.lbl_status)
        h.addSpacing(6)

        self.btn_start = QPushButton("▶  START CAPTURE")
        self.btn_start.setStyleSheet(self._btn_style("#00ff9d", bold=True))
        self.btn_start.clicked.connect(self._start)
        h.addWidget(self.btn_start)

        self.btn_stop = QPushButton("⏹  STOP")
        self.btn_stop.setStyleSheet(self._btn_style("#ff4d6d"))
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self._stop)
        h.addWidget(self.btn_stop)

        return tb

    def _open_devtools(self):
        """Create and show Chromium DevTools only when requested."""
        if self.devtools_view is None:
            self.devtools_view = QWebEngineView(self)
            self.devtools_view.setWindowTitle("IPDS Pro — Developer Console")
            self.devtools_view.resize(1100, 720)
            self.web.page().setDevToolsPage(self.devtools_view.page())

        self.devtools_view.show()
        self.devtools_view.raise_()
        self.devtools_view.activateWindow()
        self.sb.showMessage("Developer Console opened", 3000)

    def _sep(self):
        f = QFrame()
        f.setFrameShape(QFrame.Shape.VLine)
        f.setStyleSheet("color:#21262d;")
        return f

    def _btn_style(self, color, bold=False):
        r, g, b = int(color[1:3],16), int(color[3:5],16), int(color[5:7],16)
        return (f"background:rgba({r},{g},{b},0.08);"
                f"border:1px solid rgba({r},{g},{b},0.4);"
                f"color:{color};padding:5px 14px;border-radius:4px;"
                f"font-size:12px;{'font-weight:700;' if bold else ''}"
                f"min-height:28px;")

    # ── Interface loading ─────────────────────────────────────────────────────
    def _load_interfaces(self):
        self.iface_combo.clear()
        self.iface_map = {}
        if not SCAPY_OK:
            self.iface_combo.addItem("(Scapy not installed)")
            return

        try:
            if platform.system() == "Windows":
                if get_windows_if_list is None:
                    raise RuntimeError("Windows adapter enumeration is unavailable.")
                ifaces = get_windows_if_list()
                skip = {"Filter", "Scheduler", "Driver", "Loopback", "Pseudo",
                        "Kernel", "Virtual", "VPN", "TAP", "Hyper-V"}
                real = [item for item in ifaces
                        if not any(term in item.get("name", "") for term in skip)
                        and item.get("guid")]
                real.sort(key=lambda item: 0 if "Wi-Fi" in item.get("name", "") else 1)
                for item in real:
                    ips = [ip for ip in item.get("ips", [])
                           if ip.startswith(("192.", "10.", "172."))]
                    label = f"{item['name']}  ({ips[0]})" if ips else item["name"]
                    self.iface_map[label] = f"\\Device\\NPF_{item['guid']}"
                    self.iface_combo.addItem(label)
            else:
                for name in get_if_list():
                    if name == "lo":
                        continue
                    state_path = os.path.join("/sys/class/net", name, "operstate")
                    try:
                        with open(state_path, "r", encoding="utf-8") as state_file:
                            if state_file.read().strip() != "up":
                                continue
                    except OSError:
                        pass
                    try:
                        address = get_if_addr(name)
                    except Exception:
                        address = "0.0.0.0"
                    label = f"{name}  ({address})" if address != "0.0.0.0" else name
                    self.iface_map[label] = name
                    self.iface_combo.addItem(label)

            if not self.iface_map:
                self.iface_combo.addItem("(no active interfaces found)")
                log.warning("No active network interfaces detected.")
        except Exception as exc:
            log.error("Interface enumeration failed: %s", exc)
            self.iface_combo.addItem("(interface detection failed)")

    # ── Capture control ───────────────────────────────────────────────────────
    def _start(self):
        label = self.iface_combo.currentText()
        iface = self.iface_map.get(label)
        if not iface:
            detail = ("Install Npcap and restart as Administrator."
                      if platform.system() == "Windows"
                      else "Check that a network interface is active and run with capture permissions (sudo).")
            QMessageBox.warning(self, "No Interface",
                "No active network interface is selected.\\n" + detail)
            return

        self.worker = CaptureWorker(iface, self.engine, self.response.blocked_set(),
                                         ip_tracker=self.ip_tracker)
        self.worker.signals.packet.connect(self._on_packet)
        self.worker.signals.alert.connect(self._on_alerts)
        self.worker.signals.error.connect(self._on_error)
        self.worker.start()

        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.lbl_status.setText("MONITORING ACTIVE")
        self.lbl_status.setStyleSheet(
            "color:#00ff9d;font-family:'Courier New';font-size:11px;"
            "padding:3px 10px;background:rgba(0,255,157,0.06);"
            "border:1px solid rgba(0,255,157,0.2);border-radius:4px;")
        log.info(f"Capture started: {iface}")
        self._js("const e=document.getElementById('nav-status-txt');"
                 "if(e) e.textContent='MONITORING ACTIVE';")

    def _stop(self):
        if self.worker:
            self.worker.stop()
            if not self.worker.wait(3000):
                log.warning("Capture thread did not stop within 3s")
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.lbl_status.setText("STOPPED")
        self.lbl_status.setStyleSheet(
            "color:#7d8590;font-family:'Courier New';font-size:11px;"
            "padding:3px 10px;background:rgba(125,133,144,0.06);"
            "border:1px solid rgba(125,133,144,0.2);border-radius:4px;")
        log.info("Capture stopped")

    # ── Packet → live feed ────────────────────────────────────────────────────
    def _on_packet(self, p: dict):
        self.metrics.on_packet(p)
        # Persist raw packet to DB (packets table) — full audit trail
        self.db.save_packet(p)
        sev = p.get("sev", "")
        cls = ("danger"  if sev in ("HIGH","CRITICAL","BLOCKED") else
               "warning" if sev == "MEDIUM" else "safe")
        act = ("block" if sev in ("HIGH","CRITICAL","BLOCKED") else
               "alert" if sev == "MEDIUM" else "allow")

        # Buffer ingestAlert payload — only non-alert / BLOCKED packets here.
        # (Alerted packets are buffered via _on_alerts.)
        if not p.get("alert_msg") or sev == "BLOCKED":
            self._buf_alerts.append({
                "type":      p.get("alert_msg", p.get("proto","TCP")),
                "category":  sev if sev else "Traffic",
                "severity":  ("HIGH" if sev == "BLOCKED" else "LOW"),
                "src_ip":    p.get("src",""),
                "src":       p.get("src",""),
                "timestamp": p.get("time",""),
                "action":    act,
            })

        # Packet-flow view: one bounded metadata record per observed packet.
        # The persistent packet/EVE stores remain the complete audit sources.
        risk = (
            "HIGH" if sev in ("HIGH", "CRITICAL", "BLOCKED") else
            "SUSPICIOUS" if sev == "MEDIUM" else "NORMAL"
        )
        self._buf_flows.append({
            "src": p.get("src", ""),
            "dst": p.get("dst", ""),
            "src_port": p.get("sport", 0),
            "dst_port": p.get("dport", 0),
            "protocol": p.get("proto", "OTHER"),
            "packets": 1,
            "bytes": p.get("size", 0),
            "tcp_flags": p.get("tcp_flags", ""),
            "timestamp": p.get("time", ""),
            "risk": risk,
        })
        if len(self._buf_flows) > 400:
            del self._buf_flows[:-400]

    # ── Alerts → dashboard + DB + response ───────────────────────────────────
    def _on_alerts(self, p: dict, alerts: list):
        for a in alerts:
            self.metrics.on_alert(a, src_ip=p.get("src",""))
            self.db.save_alert(p, a)

            # Share existing IPDS network alerts with the advisory behavioural detector.
            try:
                self.altron_endpoint_adapter.analyze_ipds_alert(p, a)
            except (ValueError, TypeError, KeyError) as telemetry_exc:
                log.debug("[ULTRON] Network telemetry normalization skipped: %s",
                          str(telemetry_exc)[:160])

            # ULTRON receives the same real detection event as a structured incident.
            try:
                incident = self.altron_brain.ingest_incident({
                    "source_ip": p.get("src", ""), "severity": a.get("sev", "INFO"),
                    "category": a.get("cat", ""), "signature": a.get("msg", ""),
                    "threat_score": a.get("threat_score", 0),
                })
                self._altron_latest_incident = incident["id"]
                with self._altron_incident_lock:
                    self._altron_pending_incidents.append(incident)
                    if len(self._altron_pending_incidents) > 100:
                        self._altron_pending_incidents = self._altron_pending_incidents[-100:]

                # First live ULTRON response adapter: reversible, five-minute
                # temporary blocking only. It is opt-in and policy-gated.
                altron_policy = self.altron_policy.get()
                plan = self.altron_brain.plan_response(incident)
                if (altron_policy["enabled"]
                        and altron_policy["automation_level"] == "autonomous"
                        and plan["execution"] == "eligible_for_reviewed_adapter"
                        and plan["action"] == "TEMP_BLOCK"):
                    source_ip = incident["source_ip"]
                    if source_ip != "unknown" and not self.response.is_blocked(source_ip):
                        self.response.respond(
                            source_ip, "TEMP_BLOCK",
                            "ULTRON policy: " + incident["signature"][:180],
                            duration_seconds=300,
                        )
                        engine_state = self.response.is_blocked(source_ip)
                        self.altron_brain.record_action(
                            incident["id"], "TEMP_BLOCK",
                            "registered" if engine_state else "not_registered",
                            actor="ULTRON",
                            details={"response_engine_state": engine_state,
                                     "firewall_rule_verification": "not_independently_available",
                                     "duration_seconds": 300},
                        )
            except Exception as exc:
                log.error("[ULTRON] Incident intake failed: %s", exc)

            # Queue local Ollama investigation without blocking packet capture/UI.
            try:
                self.sentinel_agents.submit(p, a)
            except Exception as exc:
                log.error("[Sentinel AI] Could not queue investigation: %s", exc)

            # ── Geo Intelligence: record this attack event ────────────────────────
            if self.ip_tracker:
                src_ip_for_geo = p.get("src", "")
                if src_ip_for_geo:
                    score_delta = float(a.get("threat_score", 0)) * 0.1
                    try:
                        self.ip_tracker.on_attack(
                            src_ip=src_ip_for_geo,
                            category=a.get("cat", ""),
                            score_delta=score_delta,
                        )
                        log.debug(
                            f"[GeoTrack] on_attack — src={src_ip_for_geo} "
                            f"cat={a.get('cat','')} "
                            f"score_delta={score_delta:.2f}"
                        )
                    except Exception as exc:
                        log.error(f"[GeoTrack] on_attack error for {src_ip_for_geo}: {exc}")

            # Sentinel's Ollama agents are advisory in this phase. They do not
            # execute firewall actions; the legacy IPDS IPS engine below keeps
            # its existing signature-driven behaviour.
            policy = self.sentinel_settings.get()
            src_ip = p.get("src", "")

            # Preserve the original IPS mode behaviour for existing IPDS users.
            # In Sentinel autonomous mode, cap engine permanent-block requests
            # to temporary blocks; permanent firewall changes stay out of scope.
            if self.ips_mode or a["action"] in ("PERM_BLOCK", "TEMP_BLOCK"):
                response_action = a["action"]
                if policy.get("ai_enabled") and policy.get("mode") == "autonomous":
                    if response_action == "PERM_BLOCK":
                        response_action = "TEMP_BLOCK"
                self.response.respond(src_ip, response_action, a["msg"])

            # ── Buffer ingestAlert payload ─────────────────────────────────────
            action_str_js = ("block"  if a.get("action") in ("PERM_BLOCK","TEMP_BLOCK") else
                             "alert"  if a.get("action") == "ALERT" else "allow")
            corr_val = a.get("correlation", "")
            ts_val   = round(a.get("threat_score", 0), 1)
            log.debug("_on_alerts buffer | src=%s | threat_score=%.1f | correlation=%r",
                      p.get("src"), ts_val, corr_val)
            self._buf_alerts.append({
                "type":         a.get("msg", a.get("cat","Unknown")),
                "category":     a.get("cat",""),
                "severity":     a.get("sev","INFO"),
                "src_ip":       p.get("src",""),
                "src":          p.get("src",""),
                "timestamp":    p.get("time",""),
                "action":       action_str_js,
                "threat_score": ts_val,
                "correlation":  corr_val,
            })
            self._queue_globe_threat(p, a)

            # ── Push threat profile to dashboard ──────────────────────────────
            profile = self.engine.get_profile(p["src"])
            if profile:
                self._buf_threats.append({
                    "src_ip":       p.get("src",""),
                    "score":        round(profile.score, 1),
                    "risk":         profile.risk,
                    "categories":   sorted(profile.categories),
                    "alert_count":  profile.alert_count,
                    "block_status": profile.block_status,
                })

            # ── Push correlation event to dashboard ────────────────────────────
            if a.get("correlation"):
                cats_seen = sorted(profile.categories) if profile else []
                self._buf_corrs.append({
                    "timestamp":   p.get("time",""),
                    "src_ip":      p.get("src",""),
                    "correlation": a.get("correlation",""),
                    "categories":  cats_seen,
                    "score":       round(a.get("threat_score", 0), 1),
                })

            # Tray notification for high-severity alerts
            if a["sev"] in ("CRITICAL", "HIGH"):
                self.tray.showMessage(
                    f"[{a['sev']}] {a['msg']}",
                    f"{p['src']} -> score {a.get('threat_score',0):.0f} | {a['action']}",
                    QSystemTrayIcon.MessageIcon.Critical, 5000)

            log.warning(json.dumps({
                "event":"ALERT","msg":a["msg"],"sev":a["sev"],
                "src":p["src"],"score":a.get("threat_score",0),
                "action":a["action"],"corr":a.get("correlation","")}))


    # ── Verified GeoIP event → 3D globe ───────────────────────────────────────
    def _queue_globe_threat(self, packet: dict, alert: dict, force_block: bool = False):
        """Queue a real detection only when its source has usable GeoIP coordinates."""
        if not self.ip_tracker:
            return

        src_ip = str(packet.get("src", "") or "").strip()
        if not src_ip:
            return

        try:
            src_stats = self.ip_tracker.get(src_ip)
            src_geo = getattr(src_stats, "geo", None) if src_stats else None
            if not src_geo:
                return

            start_lat = float(getattr(src_geo, "latitude", 0.0) or 0.0)
            start_lng = float(getattr(src_geo, "longitude", 0.0) or 0.0)
            source_country = (
                getattr(src_geo, "country_name", "") or
                getattr(src_geo, "country", "") or ""
            )
            # GeoLite city coordinates are required. ASN-only or private-IP
            # records must never be plotted at the default (0, 0) coordinate.
            if (
                getattr(src_geo, "is_private", False) or
                getattr(src_geo, "is_loopback", False) or
                getattr(src_geo, "is_multicast", False) or
                not source_country or
                not (-90.0 <= start_lat <= 90.0) or
                not (-180.0 <= start_lng <= 180.0) or
                (start_lat == 0.0 and start_lng == 0.0)
            ):
                return

            severity = "BLOCKED" if force_block else str(alert.get("sev", "MEDIUM")).upper()
            event = {
                "startLat": start_lat,
                "startLng": start_lng,
                "type": str(alert.get("msg") or alert.get("cat") or "Suspicious activity")[:180],
                "severity": severity,
                "sourceIp": src_ip,
                "sourceCountry": source_country,
                "targetLocation": "Destination coordinates unavailable",
                "timestamp": str(packet.get("time") or datetime.now().strftime("%H:%M:%S")),
                "eventSource": "IPDS",
                "action": str(alert.get("action") or ("BLOCKED" if force_block else "ALERT")),
            }

            # Draw a route only if the destination also has a real, non-private
            # GeoIP city location. Otherwise the frontend renders a source marker.
            dst_ip = str(packet.get("dst", "") or "").strip()
            if dst_ip:
                dst_stats = self.ip_tracker.get(dst_ip)
                dst_geo = getattr(dst_stats, "geo", None) if dst_stats else None
                if dst_geo:
                    end_lat = float(getattr(dst_geo, "latitude", 0.0) or 0.0)
                    end_lng = float(getattr(dst_geo, "longitude", 0.0) or 0.0)
                    dst_country = (
                        getattr(dst_geo, "country_name", "") or
                        getattr(dst_geo, "country", "") or ""
                    )
                    if (
                        not getattr(dst_geo, "is_private", False) and
                        not getattr(dst_geo, "is_loopback", False) and
                        not getattr(dst_geo, "is_multicast", False) and
                        dst_country and
                        -90.0 <= end_lat <= 90.0 and
                        -180.0 <= end_lng <= 180.0 and
                        not (end_lat == 0.0 and end_lng == 0.0)
                    ):
                        event.update({
                            "endLat": end_lat,
                            "endLng": end_lng,
                            "targetLocation": ", ".join(
                                part for part in (
                                    getattr(dst_geo, "city", "") or "",
                                    dst_country
                                ) if part
                            ),
                        })

            self._buf_globe_threats.append(event)
            if len(self._buf_globe_threats) > 100:
                del self._buf_globe_threats[:-100]
        except (TypeError, ValueError, AttributeError) as exc:
            log.debug("[Globe] Skipped event for %s: %s", src_ip, exc)

    # ── Buffered UI flush — called every 3 s by _flush_timer ─────────────────
    def _flush_ui_buffer(self):
        if not self._page_loaded:
            return

        alerts  = self._buf_alerts[:]
        flows   = self._buf_flows[:]
        threats = self._buf_threats[:]
        corrs   = self._buf_corrs[:]
        globe_threats = self._buf_globe_threats[:]
        self._buf_alerts.clear()
        self._buf_flows.clear()
        self._buf_threats.clear()
        self._buf_corrs.clear()
        self._buf_globe_threats.clear()

        if not alerts and not flows and not threats and not corrs and not globe_threats:
            return

        parts: list[str] = []

        # 1. Batch ingestAlert calls.
        #    - Set _renderInProgress = true so the JS debounced timer knows a
        #      batch flush is running and won't double-fire heavy renders.
        #    - Suppress all per-call render hooks during ingestion.
        #    - Run ONE render pass at the end.
        #    - Clear the JS debounce timer so it doesn't fire again 3s later.
        if alerts:
            payload_json = json.dumps(alerts)
            parts.append(f"""
(function(){{
    window._renderInProgress = true;
    var alerts = {payload_json};
    var _noop = function(){{}};
    var _origRenderChart   = window.renderChart;
    var _origRenderAlerts  = window.renderAlertsTable;
    var _origRenderGrid    = window.renderAttacksGrid;
    var _origRenderDonut   = window.renderDonut;
    var _origUpdateFilter  = window.updateTypeFilter;
    window.renderChart      = _noop;
    window.renderAlertsTable= _noop;
    window.renderAttacksGrid= _noop;
    window.renderDonut      = _noop;
    window.updateTypeFilter = _noop;
    alerts.forEach(function(a){{
        if(window.ingestAlert) window.ingestAlert(a);
    }});
    window.renderChart      = _origRenderChart;
    window.renderAlertsTable= _origRenderAlerts;
    window.renderAttacksGrid= _origRenderGrid;
    window.renderDonut      = _origRenderDonut;
    window.updateTypeFilter = _origUpdateFilter;
    // Cancel any pending JS debounce timer — we're about to render now
    if(window._heavyRenderTimer){{ clearTimeout(window._heavyRenderTimer); window._heavyRenderTimer=null; }}
    // Single render pass
    if(window.batchUpdateChart)     window.batchUpdateChart();
    if(window.renderAlertsTable)    window.renderAlertsTable();
    if(window.renderAttacksGrid)    window.renderAttacksGrid();
    if(window.renderDonut)          window.renderDonut();
    if(window.updateTypeFilter)     window.updateTypeFilter();
    if(window.updateHeroCounters)   window.updateHeroCounters();
    if(window.updateSummaryMetrics) window.updateSummaryMetrics();
    window._renderInProgress = false;
}})();""")

        # 2. Push threat profile updates
        if threats:
            threats_json = json.dumps(threats)
            parts.append(f"""
(function(){{
    var profiles = {threats_json};
    profiles.forEach(function(p){{
        if(window.ingestThreatProfile) window.ingestThreatProfile(p);
    }});
    if(window.renderThreatScores) window.renderThreatScores();
}})();""")

        # 3. Push correlation events
        if corrs:
            corrs_json = json.dumps(corrs)
            parts.append(f"""
(function(){{
    var corrs = {corrs_json};
    corrs.forEach(function(c){{
        if(window.ingestCorrelation) window.ingestCorrelation(c);
    }});
    if(window.renderCorrelations) window.renderCorrelations();
}})();""")

        # 4. Batch ingestFlow calls
        if flows:
            flows_json = json.dumps(flows)
            parts.append(f"""
(function(){{
    var flows = {flows_json};
    if(window.ingestFlows) window.ingestFlows(flows);
    else if(window.ingestFlow) flows.forEach(function(f){{ window.ingestFlow(f); }});
}})();""")

        # 5. Push verified GeoIP-backed threat events to the 3D Earth.
        if globe_threats:
            globe_json = json.dumps(globe_threats, ensure_ascii=True, default=str)
            parts.append(f"""
(function(){{
    var events = {globe_json};
    events.forEach(function(event){{
        if(window.addLiveThreat) window.addLiveThreat(event);
    }});
}})();""")

        # ONE combined JS execution — avoids multiple IPC round-trips to the
        # renderer process which each cause a compositor frame flush.
        combined = "\n".join(parts)
        self._js(combined)

    # ── Block/unblock callbacks from ResponseEngine ───────────────────────────
    def _on_sentinel_progress(self, event: dict):
        """Forward real worker lifecycle events to the WebEngine UI on the GUI thread."""
        try:
            payload = json.dumps(event, ensure_ascii=True)
            self._js(
                "if(window.ingestSentinelProgress)"
                "window.ingestSentinelProgress(" + payload + ");"
            )
        except (TypeError, ValueError) as exc:
            log.error("[Sentinel AI] Could not forward progress event: %s", exc)

    def _on_sentinel_result(self, result: dict):
        """Persist and display a completed Ollama investigation on the GUI thread."""
        try:
            self.altron_brain.record_model_assessment(result)
            os.makedirs("logs", exist_ok=True)
            with open("logs/sentinel_investigations.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(result, ensure_ascii=True) + "\n")
            payload = json.dumps(result, ensure_ascii=True)
            self._js("if(window.ingestSentinelInvestigation)window.ingestSentinelInvestigation(" + payload + ");")
            status = result.get("status", "unknown")
            log.info("[Sentinel AI] Investigation %s for %s",
                     status, result.get("source_ip", "unknown"))
        except (OSError, TypeError, ValueError) as exc:
            log.error("[Sentinel AI] Could not persist/display investigation: %s", exc)

    def _on_block_cb(self, ip: str, reason: str, temporary: bool):
        """Called from background thread — bounce UI work to GUI via QTimer."""
        QTimer.singleShot(0, lambda: self._do_block_ui(ip, reason, temporary))
        self.metrics.on_block()
        if self.ip_tracker:
            try:
                self.ip_tracker.on_block(ip)
                log.debug(f"[GeoTrack] on_block — ip={ip} temporary={temporary}")
            except Exception as exc:
                log.error(f"[GeoTrack] on_block error for {ip}: {exc}")

    def _on_unblock_cb(self, ip: str):
        QTimer.singleShot(0, lambda: self._do_unblock_ui(ip))
        self.metrics.on_unblock()
        if self.ip_tracker:
            try:
                self.ip_tracker.on_unblock(ip)
                log.debug(f"[GeoTrack] on_unblock — ip={ip}")
            except Exception as exc:
                log.error(f"[GeoTrack] on_unblock error for {ip}: {exc}")

    def _do_block_ui(self, ip: str, reason: str, temporary: bool):
        """Push a blocked-IP record into the dashboard's JS blockedIPs[] array.
        This keeps updateBlockedTable() — which rebuilds the table from blockedIPs[] —
        in sync so the row survives tab switches."""
        btype  = "TEMPORARY" if temporary else "PERMANENT"
        now    = datetime.now(timezone.utc).strftime("%H:%M:%S")
        payload = json.dumps({
            "ip":       ip,
            "reason":   reason,
            "time":     now,
            "severity": "HIGH",
            "btype":    btype,
        })
        self._js(f"if(window.ingestBlockedIP) window.ingestBlockedIP({payload});")
        self._queue_globe_threat(
            {"src": ip, "time": now},
            {"msg": reason, "cat": "Firewall Block", "sev": "BLOCKED",
             "action": btype},
            force_block=True,
        )
        log.info(f"[UI] Block pushed to dashboard: {ip} ({btype})")

    def _do_unblock_ui(self, ip: str):
        """Remove an IP from the dashboard's JS blockedIPs[] array."""
        payload = json.dumps(ip)
        self._js(f"if(window.removeBlockedIP) window.removeBlockedIP({payload});")
        log.info(f"[UI] Unblock pushed to dashboard: {ip}")

    def _on_error(self, msg: str):
        self._stop()
        QMessageBox.critical(self, "Capture Error", msg)

    # ── IPS toggle ────────────────────────────────────────────────────────────
    def _toggle_ips(self):
        self.ips_mode = not self.ips_mode
        if self.ips_mode:
            self.btn_ips.setText("IPS: ON -- AUTO BLOCKING")
            self.btn_ips.setStyleSheet(self._btn_style("#ff4d6d", bold=True))
            self._js("typeof toast==='function'&&"
                     "toast('IPS ON -- threats auto-blocked','error');")
        else:
            self.btn_ips.setText("IPS: OFF")
            self.btn_ips.setStyleSheet(self._btn_style("#ffaa00"))
            self._js("typeof toast==='function'&&"
                     "toast('IPS Mode OFF','warn');")

    # ── Whitelist dialog ──────────────────────────────────────────────────────
    def _whitelist_dialog(self):
        ip, ok = QInputDialog.getText(
            self, "Add to Whitelist",
            "Enter IP or CIDR to never block\n(e.g. 192.168.1.0/24 or 10.0.0.1):")
        if ok and ip.strip():
            self.response.whitelist_add(ip.strip())
            self._js(f"typeof toast==='function'&&"
                     f"toast('Whitelisted: {_html.escape(ip.strip())}','warn');")

    # ── Export CSV ────────────────────────────────────────────────────────────
    def _export_csv(self):
        path = self.db.export_csv()
        QMessageBox.information(self, "Export Complete",
            f"Alerts exported to:\n{os.path.abspath(path)}")

    # ── Page loaded — inject JS bridge ───────────────────────────────────────
    def _page_ready(self, ok):
        if not ok:
            log.error("[StartupTiming] Dashboard load failed after %.3fs", time.perf_counter() - self._startup_t0)
            return
        log.info("[StartupTiming] Dashboard page ready: %.3fs", time.perf_counter() - self._startup_t0)
        self._page_loaded = True

        # JS bridge — block/unblock commands from dashboard buttons
        self._js("""
        window.ipdsBlock = function(ip, reason){
            window._ipds_block_target = {ip:ip, reason:reason};
        };
        window.ipdsUnblock = function(ip){
            window._ipds_unblock_target = ip;
        };
        """)

        # Send the persisted Sentinel policy to the dashboard.
        policy_json = json.dumps(self.sentinel_settings.get(), ensure_ascii=True)
        self._js("if(window.sentinelApplySettings)window.sentinelApplySettings(" + policy_json + ");")
        self._push_altron_status()

        # JS bridge polling timer
        self._bridge_timer = QTimer()
        self._bridge_timer.timeout.connect(self._poll_js_bridge)
        self._bridge_timer.start(500)

        # Start the UI flush timer — 3s batch interval matches JS debounce
        self._flush_timer = QTimer()
        self._flush_timer.timeout.connect(self._flush_ui_buffer)
        self._flush_timer.start(3000)  # 3-second batch interval

        # ── Geo Intelligence: push geo data to dashboard every 3 s ─────────────
        # Start the timer whenever ip_tracker is available — even if geo_db
        # is None (DB open failure), _flush_geo has its own None guards.
        if GEO_OK and self.ip_tracker:
            self._geo_timer = QTimer()
            self._geo_timer.timeout.connect(self._flush_geo)
            self._geo_timer.start(3_000)   # 3-second real-time refresh
            # Push initial geo data immediately (don't wait 3s for first render)
            QTimer.singleShot(1_500, self._flush_geo)
            log.info("[GeoInit] Geo flush timer started — interval=3s")

        # Restore blocked IPs from DB
        for ip, reason, ts in self.db.get_blocked():
            self._do_block_ui(ip, reason, False)

        self.sb.showMessage(
            "Dashboard ready — select interface and click START CAPTURE")

    def _poll_js_bridge(self):
        self._js("""(function(){
            var b=window._ipds_block_target;
            if(b){window._ipds_block_target=null;
                  window._ipds_pending_block=JSON.stringify(b);}
            var u=window._ipds_unblock_target;
            if(u){window._ipds_unblock_target=null;
                  window._ipds_pending_unblock=u;}
        })();""")
        self.web.page().runJavaScript(
            "window._ipds_pending_block||''", self._handle_block_cmd)
        self.web.page().runJavaScript(
            "window._ipds_pending_unblock||''", self._handle_unblock_cmd)
        self.web.page().runJavaScript(
            "window._sentinel_pending_settings||''", self._handle_sentinel_settings)
        self.web.page().runJavaScript(
            "window.__ultronTakePendingCommand ? (window.__ultronTakePendingCommand()||'') : (function(){var command=window._altron_pending_command||'';window._altron_pending_command=null;return command;})()", self._handle_altron_command)
        with self._altron_incident_lock:
            pending = self._altron_pending_incidents[:]
            self._altron_pending_incidents.clear()
        for incident in pending:
            payload = json.dumps(incident, ensure_ascii=True)
            self._js("if(window.ingestAltronIncident)window.ingestAltronIncident(" + payload + ");")
        if pending:
            self._push_altron_status()

    def _push_altron_status(self):
        try:
            status = self.altron_brain.status()
            honey = self.altron_honeypot.status()
            policy = self.altron_policy.get()
            endpoint_status = self.altron_endpoint_adapter.status()
            endpoint_monitoring = self.altron_endpoint_worker.status()
            detection_engineering = self.altron_detection_engineering.status()
            rule_deployment = self.altron_rule_deployment.status()
            pending_approvals = len(self.altron_approvals.list_pending())
            evidence_root = self.altron_evidence.root
            status.update({
                "honeypot_active": honey["active"], "honeypot_ports": honey["ports"],
                "evidence_root": str(evidence_root),
                "redteam_scope_count": len(policy.get("redteam_scope", [])),
                "threat_intel": "local IOC store",
                "pending_approvals": pending_approvals,
                "agent_mode": "bounded specialist multi-agent reasoning",
                "agent_orchestration": self.altron_agent.status(),
                "endpoint_telemetry": endpoint_status,
                "endpoint_monitoring": endpoint_monitoring,
                "detection_engineering": detection_engineering,
                "rule_deployment": rule_deployment,
            })
            status["operational_readiness"] = build_operational_readiness(
                ultron_enabled=policy.get("enabled") is True,
                automation_level=policy.get("automation_level", "assisted"),
                capture_available=SCAPY_OK,
                capture_running=bool(self.worker and self.worker.isRunning()),
                geoip_city_available=bool(getattr(self.geo_engine, "_city_reader", None)),
                geoip_asn_available=bool(getattr(self.geo_engine, "_asn_reader", None)),
                endpoint_adapter=endpoint_status,
                endpoint_monitoring=endpoint_monitoring,
                incident_store_available=getattr(self.altron_brain, "store", None) is not None,
                evidence_vault_available=(
                    evidence_root.is_dir() and os.access(str(evidence_root), os.R_OK)
                ),
                detection_engineering_available=self.altron_detection_engineering is not None,
                rule_deployment_available=self.altron_rule_deployment is not None,
                rule_deployment=rule_deployment,
                pending_approvals=pending_approvals,
            )
            payload = json.dumps(status, ensure_ascii=True)
            self._js("if(window.ingestAltronStatus)window.ingestAltronStatus(" + payload + ");")
        except Exception as exc:
            log.error("[ULTRON] Status update failed: %s", exc)

    def _handle_altron_command(self, value):
        if not value:
            return
        # The JavaScript FIFO removes a command atomically when the bridge polls it.\n        try:
            command = json.loads(value)
            action = command.get("action")
            if action == "set_enabled" and isinstance(command.get("enabled"), bool):
                enabled = command["enabled"]
                # ULTRON mode is independent of Sentinel AI preferences.
                # Disabling ULTRON must not disable normal Sentinel/IPDS analysis.
                self.altron_policy.update({"enabled": enabled})
                if not enabled:
                    self.altron_honeypot.stop()
                log.warning("[ULTRON] Defence layer %s", "enabled" if enabled else "disabled")
            elif action == "set_automation":
                self.altron_policy.update({"automation_level": command.get("level")})
            elif action == "honeypot_start":
                policy = self.altron_policy.get()
                if not policy["enabled"]:
                    raise ValueError("Enable ULTRON before starting honey ports.")
                result = self.altron_honeypot.start(policy["honeypot_ports"])
                log.warning("[ULTRON] Honeypot start result: %s", result)
            elif action == "honeypot_stop":
                self.altron_honeypot.stop()
            elif action == "investigate_latest":
                if not self._altron_latest_incident:
                    raise ValueError("No incident has been received yet.")
                result = self.altron_brain.investigate(self._altron_latest_incident)
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestAltronInvestigation)window.ingestAltronInvestigation(" + payload + ");")
            elif action == "run_investigation":
                result = self.altron_brain.investigate(command.get("incident_id"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronInvestigationWorkspace)window.ingestUltronInvestigationWorkspace(" + payload + ");")
            elif action == "threat_hunt":
                result = self.altron_brain.threat_hunt(command.get("query", ""), command.get("limit", 50))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronInvestigationWorkspace)window.ingestUltronInvestigationWorkspace(" + payload + ");")
            elif action == "investigation_report":
                result = self.altron_brain.investigation_report(
                    command.get("incident_id"), command.get("report_type", "technical"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronInvestigationWorkspace)window.ingestUltronInvestigationWorkspace(" + payload + ");")
            elif action == "analyze_detection_event":
                result = self.altron_brain.analyze_telemetry_event(command.get("event"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronDetectionResult)window.ingestUltronDetectionResult(" + payload + ");")
            elif action == "ingest_detection_batch":
                result = self.altron_brain.analyze_telemetry_batch(command.get("events"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronDetectionResult)window.ingestUltronDetectionResult(" + payload + ");")
            elif action == "collect_endpoint_telemetry":
                result = self.altron_endpoint_adapter.collect()
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEndpointTelemetryResult)window.ingestUltronEndpointTelemetryResult(" + payload + ");")
            elif action == "start_endpoint_monitoring":
                result = {"status": "monitoring_started", **self.altron_endpoint_worker.start()}
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEndpointTelemetryResult)window.ingestUltronEndpointTelemetryResult(" + payload + ");")
            elif action == "stop_endpoint_monitoring":
                result = {"status": "monitoring_stopped", **self.altron_endpoint_worker.stop()}
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEndpointTelemetryResult)window.ingestUltronEndpointTelemetryResult(" + payload + ");")
            elif action == "endpoint_monitoring_status":
                result = {"status": "monitoring_status", **self.altron_endpoint_worker.status()}
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEndpointTelemetryResult)window.ingestUltronEndpointTelemetryResult(" + payload + ");")
            elif action == "scan_endpoint_integrity":
                paths = command.get("paths")
                if isinstance(paths, str):
                    paths = [item.strip() for item in paths.splitlines() if item.strip()]
                if not isinstance(paths, list) or not paths:
                    raise ValueError("Provide relative paths beneath configured integrity roots.")
                scan = self.altron_endpoint_intel.scan_files(paths[:50])
                analysis = None
                changes = scan.get("changes", []) if isinstance(scan, dict) else []
                if changes:
                    event_ids = sorted(str(item.get("event_id", "")) for item in changes)
                    operation = "delete" if all(item.get("event_type") == "file_deleted" for item in changes) else (
                        "write" if any(item.get("event_type") == "file_modified" for item in changes) else "create")
                    analysis = self.altron_brain.analyze_telemetry_event({
                        "event_id": "integrity-" + hashlib.sha256("|".join(event_ids).encode("utf-8")).hexdigest()[:24],
                        "event_type": "file", "observed_at": changes[-1].get("observed_at"),
                        "host_id": platform.node(), "source": "file_integrity",
                        "source_type": "file_integrity", "parse_quality": 95,
                        "operation": operation, "file_count": len(changes),
                    })
                result = {
                    "available": bool(scan.get("available")),
                    "enabled": bool(scan.get("enabled")),
                    "scanned_files": int(scan.get("scanned_files", 0) or 0),
                    "changes_detected": len(changes),
                    "complete": bool(scan.get("complete", False)),
                    "truncated": bool(scan.get("truncated", False)),
                    "rejected_count": len(scan.get("rejected", [])),
                    "bytes_hashed": int(scan.get("bytes_hashed", 0) or 0),
                    "analysis": analysis,
                    "note": str(scan.get("note") or scan.get("reason") or "No integrity findings.")[:240],
                    "raw_paths_or_hashes_returned": False,
                }
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronIntegrityResult)window.ingestUltronIntegrityResult(" + payload + ");")
            elif action == "task":
                if not self.altron_policy.get()["enabled"]:
                    raise ValueError("Enable ULTRON before submitting brain tasks.")
                request = str(command.get("request", ""))[:1000]
                latest = self._altron_latest_incident
                with self._altron_task_lock:
                    if self._altron_task_running:
                        raise ValueError("ULTRON is already processing a task.")
                    self._altron_task_running = True
                def run_altron_task():
                    self._altron_active_task_request = request
                    try:
                        result = self.altron_agent.run(request)
                    except Exception as agent_exc:
                        log.warning("[ULTRON Agent] Advanced reasoning unavailable; using bounded task router: %s",
                                    str(agent_exc)[:240])
                        try:
                            result = self.altron_assistant.handle(request, latest)
                            result["agent_mode"] = "basic_safe_fallback"
                            result["agent_notice"] = "Multi-step model reasoning was unavailable; bounded task routing was used."
                        except Exception as exc:
                            result = {"assistant": "ULTRON", "status": "error", "error": str(exc)[:400]}
                    finally:
                        self._altron_active_task_request = ""
                        with self._altron_task_lock:
                            self._altron_task_running = False
                    self._altron_task_signals.result.emit(result)
                Thread(target=run_altron_task, name="ULTRON-Task", daemon=True).start()
            elif action == "request_temp_block":
                approval = self.altron_approvals.request_temp_block(
                    command.get("incident_id"), actor=command.get("actor", "operator"),
                    duration_seconds=command.get("duration_seconds", 300),
                    reason=command.get("reason"))
                payload = json.dumps(approval, ensure_ascii=True)
                self._js("if(window.ingestUltronApproval)window.ingestUltronApproval(" + payload + ");")
            elif action == "approve_action":
                approval = self.altron_approvals.approve(
                    command.get("approval_id"), actor=command.get("actor", "operator"))
                payload = json.dumps(approval, ensure_ascii=True)
                self._js("if(window.ingestUltronApproval)window.ingestUltronApproval(" + payload + ");")
            elif action == "reject_action":
                approval = self.altron_approvals.reject(
                    command.get("approval_id"), actor=command.get("actor", "operator"),
                    reason=command.get("reason", "Rejected by operator"))
                payload = json.dumps(approval, ensure_ascii=True)
                self._js("if(window.ingestUltronApproval)window.ingestUltronApproval(" + payload + ");")
            elif action == "list_approvals":
                payload = json.dumps(self.altron_approvals.list_pending(), ensure_ascii=True)
                self._js("if(window.ingestUltronApprovals)window.ingestUltronApprovals(" + payload + ");")
            elif action == "attach_evidence_reference":
                attached = self.altron_brain.attach_evidence_reference(
                    command.get("incident_id"),
                    {"id": command.get("reference_id"), "kind": command.get("kind", "artifact"),
                     "source": command.get("source", "operator_attached"),
                     "sha256": command.get("sha256", ""),
                     "collected_at": command.get("collected_at", ""),
                     "description": command.get("description", "")},
                    command.get("actor", "operator"))
                payload = json.dumps(attached, ensure_ascii=True)
                self._js("if(window.ingestUltronEvidenceReference)window.ingestUltronEvidenceReference(" + payload + ");")
            elif action == "list_evidence_references":
                payload = json.dumps(self.altron_brain.list_evidence_references(
                    command.get("incident_id"), command.get("limit", 50)), ensure_ascii=True)
                self._js("if(window.ingestUltronEvidenceReferences)window.ingestUltronEvidenceReferences(" + payload + ");")
            elif action == "list_learning_proposals":
                payload = json.dumps(self.altron_brain.list_learning_proposals(
                    command.get("limit", 50), command.get("status")), ensure_ascii=True)
                self._js("if(window.ingestUltronLearningProposals)window.ingestUltronLearningProposals(" + payload + ");")
            elif action == "refresh_learning_proposals":
                payload = json.dumps(self.altron_brain.learning_proposals(
                    command.get("minimum_samples", 5)), ensure_ascii=True)
                self._js("if(window.ingestUltronLearningProposals)window.ingestUltronLearningProposals(" + payload + ");")
            elif action == "review_learning_proposal":
                result = self.altron_brain.review_learning_proposal(
                    command.get("proposal_id"), command.get("decision"),
                    command.get("reviewer", "operator"), command.get("rationale"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronLearningProposalResult)window.ingestUltronLearningProposalResult(" + payload + ");")
            elif action == "evaluate_learning_proposal":
                result = self.altron_brain.evaluate_learning_proposal(
                    command.get("proposal_id"), command.get("dataset_id"),
                    command.get("sample_count"), command.get("precision"),
                    command.get("recall"), command.get("f1"),
                    command.get("evaluator", "operator"), command.get("summary"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronLearningProposalResult)window.ingestUltronLearningProposalResult(" + payload + ");")
            elif action == "rollback_learning_proposal":
                result = self.altron_brain.rollback_learning_proposal(
                    command.get("proposal_id"), command.get("reviewer", "operator"),
                    command.get("rationale"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronLearningProposalResult)window.ingestUltronLearningProposalResult(" + payload + ");")
            elif action == "draft_detection_candidate":
                result = self.altron_rule_drafter.create_candidate(
                    self.altron_detection_engineering, command.get("request"),
                    command.get("format"), command.get("evidence_context", ""),
                    command.get("actor", "operator"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "create_detection_candidate":
                result = self.altron_detection_engineering.create_candidate(
                    command.get("name"), command.get("format"), command.get("content"),
                    command.get("actor", "operator"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "revise_detection_candidate":
                result = self.altron_detection_engineering.revise_candidate(
                    command.get("rule_id"), command.get("content"), command.get("actor", "operator"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "validate_detection_candidate":
                result = self.altron_detection_engineering.validate_candidate(
                    command.get("rule_id"), command.get("actor", "operator"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "validate_detection_candidate_native":
                result = self.altron_detection_engineering.validate_candidate_native(
                    command.get("rule_id"), command.get("actor", "operator"),
                    command.get("suricata_config"))
                policy = self.sentinel_settings.get()
                ai_draft_for_version = any(
                    entry.get("action") == "ai_draft_generated"
                    and entry.get("version") == result.get("version")
                    for entry in self.altron_detection_engineering.audit_history(
                        command.get("rule_id")))
                if (result.get("status") == "validated" and ai_draft_for_version
                        and policy.get("rule_auto_deploy_enabled") is True
                        and policy.get("rule_deployment_enabled") is True):
                    result["deployment"] = self.altron_rule_deployment.auto_deploy_candidate(
                        command.get("rule_id"), actor="ultron-auto")
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "review_detection_candidate":
                result = self.altron_detection_engineering.review_candidate(
                    command.get("rule_id"), command.get("decision"),
                    command.get("reviewer", "operator"), command.get("rationale"))
                if command.get("decision") == "approve_deploy":
                    result["deployment"] = self.altron_rule_deployment.deploy_candidate(
                        command.get("rule_id"), command.get("reviewer", "operator"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "deploy_detection_candidate":
                result = self.altron_rule_deployment.deploy_candidate(
                    command.get("rule_id"), command.get("actor", "operator"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "rollback_detection_deployment":
                result = self.altron_rule_deployment.rollback_latest(
                    command.get("rule_id"), command.get("actor", "operator"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "update_rule_deployment_settings":
                enabled = command.get("enabled")
                root = command.get("root", "")
                reload_enabled = command.get("suricata_reload_enabled", False)
                auto_deploy_enabled = command.get("auto_deploy_enabled", False)
                socket_path = command.get("suricata_socket", "")
                suricatasc_path = command.get("suricatasc_path", "/usr/bin/suricatasc")
                if (not isinstance(enabled, bool) or not isinstance(reload_enabled, bool)
                        or not isinstance(auto_deploy_enabled, bool)):
                    raise ValueError("Deployment enable controls must be boolean.")
                if auto_deploy_enabled and not enabled:
                    raise ValueError("Enable managed deployment before enabling automatic AI rule deployment.")
                if enabled and (not isinstance(root, str) or not os.path.isabs(root)
                                or root in ("/", os.path.expanduser("~"))):
                    raise ValueError("Set a dedicated absolute deployment directory before enabling deployment.")
                if reload_enabled and (not isinstance(socket_path, str) or not os.path.isabs(socket_path)
                                       or not isinstance(suricatasc_path, str) or not os.path.isabs(suricatasc_path)):
                    raise ValueError("Suricata reload requires absolute control socket and binary paths.")
                updated = self.sentinel_settings.update({
                    "rule_deployment_enabled": enabled, "rule_deployment_root": root,
                    "rule_auto_deploy_enabled": auto_deploy_enabled,
                    "suricata_rule_reload_enabled": reload_enabled,
                    "suricata_socket": socket_path, "suricatasc_path": suricatasc_path})
                result = {"settings_saved": True, "deployment": self.altron_rule_deployment.status(),
                          "ai_enabled": updated.get("ai_enabled", False)}
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "rollback_detection_candidate":
                result = self.altron_detection_engineering.rollback_candidate(
                    command.get("rule_id"), command.get("target_version"),
                    command.get("reviewer", "operator"), command.get("rationale"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "list_detection_candidates":
                result = self.altron_detection_engineering.list_candidates(
                    command.get("limit", 50), command.get("status"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            elif action == "validate_detection_fixtures":
                result = self.altron_detection_engineering.run_fixture_validation(
                    command.get("scenarios"), command.get("dataset_label"),
                    command.get("lab_scope", "offline_fixture"))
                payload = json.dumps(result, ensure_ascii=True)
                self._js("if(window.ingestUltronEngineeringResult)window.ingestUltronEngineeringResult(" + payload + ");")
            else:
                raise ValueError("Unsupported ULTRON command.")
            self._push_altron_status()
        except (ValueError, TypeError, OSError, KeyError, RuntimeError, subprocess.SubprocessError, sqlite3.Error) as exc:
            log.warning("[ULTRON] Command rejected: %s", exc)
            message = json.dumps(str(exc), ensure_ascii=True)
            self._js("if(window.toast)window.toast(" + message + ",'warn');")
            self._push_altron_status()

    def _on_altron_task_result(self, result):
        try:
            payload = json.dumps(result, ensure_ascii=True)
            self._js("if(window.ingestAltronTaskResult)window.ingestAltronTaskResult(" + payload + ");")
            os.makedirs("logs", exist_ok=True)
            with open("logs/altron_tasks.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(result, ensure_ascii=True) + "\n")
        except (OSError, TypeError, ValueError) as exc:
            log.error("[ULTRON] Task result handling failed: %s", exc)

    def _handle_sentinel_settings(self, val):
        if not val:
            return
        self._js("window._sentinel_pending_settings=null;")
        try:
            incoming = json.loads(val)
            policy = self.sentinel_settings.update(incoming)
            log.warning("[Sentinel] Automation policy updated: enabled=%s mode=%s auto_investigate=%s",
                        policy["ai_enabled"], policy["mode"], policy["auto_investigate"])
            os.makedirs("logs", exist_ok=True)
            with open("logs/sentinel_audit.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(),
                                     "event": "policy_updated", "policy": policy}) + "\n")
            policy_json = json.dumps(policy, ensure_ascii=True)
            self._js("if(window.sentinelApplySettings)window.sentinelApplySettings(" + policy_json + ");")
        except (ValueError, TypeError, OSError) as exc:
            log.error("[Sentinel] Rejected invalid settings update: %s", exc)

    def _handle_block_cmd(self, val):
        if val:
            self._js("window._ipds_pending_block=null;")
            try:
                d = json.loads(val)
                self.response.manual_block(d["ip"], d.get("reason","Manual block"))
            except Exception:
                pass

    def _handle_unblock_cmd(self, val):
        if val:
            self._js("window._ipds_pending_unblock=null;")
            self.response.manual_unblock(val)

    # ── Timers ────────────────────────────────────────────────────────────────
    def _tick(self):
        snap    = self.metrics.snap()
        running = self.worker and self.worker.isRunning()
        up      = snap["uptime"]
        h, m, s = up // 3600, (up % 3600) // 60, up % 60
        self.sb.showMessage(
            f"Packets: {snap['pkt_total']:,}  |  "
            f"pkt/s: {snap['pps']}  |  "
            f"Alerts: {snap['alert_total']:,}  |  "
            f"alert/s: {snap['aps']}  |  "
            f"Blocked: {snap['blocked_cnt']}  |  "
            f"IPS: {'ON [ACTIVE]' if self.ips_mode else 'OFF'}  |  "
            f"Uptime: {h:02d}:{m:02d}:{s:02d}  |  "
            f"{'[CAPTURING]' if running else '[IDLE]'}")

        # Push live counters — use the IDs that actually exist in dashboard.html
        self._js(f"""(function(){{
            var a=document.getElementById('s-total-alerts');
            if(a) a.textContent='{snap["alert_total"]:,}';
            var b=document.getElementById('s-blocked-count');
            if(b) b.textContent='{snap["blocked_cnt"]}';
            var mb=document.getElementById('m-blocked');
            if(mb) mb.textContent='{snap["blocked_cnt"]}';
        }})();""")

    def _tick_top_ips(self):
        """Refresh top-attackers panel in dashboard every 5 seconds."""
        if not self._page_loaded:
            return
        snap  = self.metrics.snap()
        rows  = ""
        for ip, cnt in list(snap["top_ips"].items())[:8]:
            safe_ip = _html.escape(ip)
            bar     = "█" * min(cnt, 25)
            rows += (f'<tr><td style="color:#ff4d6d;font-family:monospace;'
                     f'padding:3px 8px">{safe_ip}</td>'
                     f'<td style="color:#484f58;font-size:10px;padding:3px 4px">{bar}</td>'
                     f'<td style="color:#8b949e;padding:3px 8px">{cnt}</td></tr>')

        # Category breakdown
        cat_rows = ""
        for cat, cnt in list(snap["cats"].items())[:6]:
            cat_rows += (f'<tr><td style="color:#8b949e;padding:2px 8px">{_html.escape(cat)}</td>'
                         f'<td style="color:#58a6ff;padding:2px 8px">{cnt}</td></tr>')

        self._js(f"""(function(){{
            var t=document.getElementById('top-attackers-table');
            if(t) t.innerHTML='{rows}';
            var c=document.getElementById('cat-breakdown-table');
            if(c) c.innerHTML='{cat_rows}';
        }})();""")

    # ── Periodic blocked-IP sync — push full DB list to JS every 5s ─────────
    def _tick_blocked_sync(self):
        """Re-sync the full blocked-IP list from SQLite → JS blockedIPs[].
        This is the safety net: even if a real-time push was missed (e.g. the
        page wasn't ready yet), the table will catch up within 5 seconds."""
        if not self._page_loaded:
            return
        rows = self.db.get_blocked()   # [(ip, reason, ts), ...]
        records = []
        for ip, reason, ts in rows:
            records.append({"ip": ip, "reason": reason,
                            "time": ts, "severity": "HIGH", "btype": "PERMANENT"})
        payload = json.dumps(records)
        self._js(f"if(window.syncBlockedIPs) window.syncBlockedIPs({payload});")

    # ── Sysmon tick — CPU / RAM / GPU ─────────────────────────────────────────
    def _tick_sysmon(self):
        """Push CPU/RAM/GPU metrics to dashboard every 1.5 seconds."""
        if not self._page_loaded:
            return
        data: dict = {}

        if PSUTIL_OK:
            data["cpu_pct"]      = psutil.cpu_percent(interval=None)
            data["cpu_cores"]    = psutil.cpu_count(logical=True)
            freq = psutil.cpu_freq()
            data["cpu_freq_ghz"] = round(freq.current / 1000, 2) if freq else 0
            mem = psutil.virtual_memory()
            data["ram_pct"]      = mem.percent
            data["ram_used_gb"]  = round(mem.used  / (1024**3), 2)
            data["ram_total_gb"] = round(mem.total / (1024**3), 2)
        else:
            data.update({"cpu_pct": 0, "cpu_cores": 0, "cpu_freq_ghz": 0,
                         "ram_pct": 0, "ram_used_gb": 0, "ram_total_gb": 0})

        # GPU — try GPUtil first, then pynvml
        gpu_ok = False
        if GPUTIL_OK:
            try:
                gpus = GPUtil.getGPUs()
                if gpus:
                    g = gpus[0]
                    data["gpu_pct"]         = g.load * 100
                    data["gpu_name"]        = g.name
                    data["gpu_mem_used_mb"] = g.memoryUsed
                    data["gpu_mem_total_mb"]= g.memoryTotal
                    gpu_ok = True
            except Exception:
                pass
        if not gpu_ok and PYNVML_OK:
            try:
                handle = pynvml.nvmlDeviceGetHandleByIndex(0)
                util   = pynvml.nvmlDeviceGetUtilizationRates(handle)
                mem_i  = pynvml.nvmlDeviceGetMemoryInfo(handle)
                name   = pynvml.nvmlDeviceGetName(handle)
                data["gpu_pct"]         = util.gpu
                data["gpu_name"]        = name if isinstance(name, str) else name.decode()
                data["gpu_mem_used_mb"] = mem_i.used  / (1024**2)
                data["gpu_mem_total_mb"]= mem_i.total / (1024**2)
                gpu_ok = True
            except Exception:
                pass
        if not gpu_ok:
            data["gpu_pct"] = None

        # Use a JS assignment via a temp global to avoid any f-string/quote
        # escaping issues with GPU names or floats.
        js_payload = json.dumps(data)          # always valid JSON / valid JS literal
        self._js(
            f"(function(){{ var d={js_payload};"
            f" if(window.ingestSysmon) window.ingestSysmon(d); }})();"
        )

    # ── Flow emit — called by detection engine on each matched packet ─────────
    def _emit_flow(self, src: str, dst: str, protocol: str,
                   packets: int, risk: str):
        """Buffer a network flow event — flushed in the next UI tick."""
        self._buf_flows.append({
            "src":      src,
            "dst":      dst,
            "protocol": protocol,
            "packets":  packets,
            "risk":     risk,
        })

    # ── System tray ───────────────────────────────────────────────────────────
    def _setup_tray(self):
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(self.style().standardIcon(
            self.style().StandardPixmap.SP_DriveNetIcon))
        self.tray.setToolTip("IPDS Pro — Running")
        m = QMenu()
        m.addAction("Show",  self.show)
        m.addAction("Hide",  self.hide)
        m.addSeparator()
        m.addAction("Start Capture", self._start)
        m.addAction("Stop Capture",  self._stop)
        m.addSeparator()
        m.addAction("Quit", QApplication.quit)
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r:
            (self.show(), self.raise_())
            if r == QSystemTrayIcon.ActivationReason.DoubleClick else None)
        self.tray.show()

    def _js(self, code: str):
        if self._page_loaded:
            try:
                self.web.page().runJavaScript(code)
            except Exception as _js_exc:
                log.error("[JS] runJavaScript error: %s", _js_exc)

    def _flush_geo(self):
        """
        Push geo intelligence data to the dashboard JS bridge every 3 s.

        Strategy:
          1. Read in-memory IPStats from ip_tracker (zero-lag, never stale).
          2. Merge with DB data for country/cloud/TOR aggregates (updated by
             the IPTracker background flush thread every 5 s).
          3. Build the JSON payload and call window.ingestGeoData(data).

        Private / local IPs ARE included — they are valuable for internal
        lateral-movement detection even without geo coordinates.
        """
        if getattr(self, '_geo_closing', False):
            return
        if not self._page_loaded:
            log.debug("[GeoFlush] Skipped — page not ready yet")
            return
        if not self.ip_tracker:
            log.debug("[GeoFlush] Skipped — ip_tracker not initialised")
            return

        try:
            # ── 1. Real-time IP table from in-memory tracker ──────────────────
            live_stats: list[dict] = self.ip_tracker.get_all_dict()
            log.info(f"[GeoFlush] In-memory ip_tracker has {len(live_stats)} IPs")

            # Flatten nested GeoRecord into the row dict expected by the dashboard
            ip_table: list[dict] = []
            for s in live_stats:
                geo = s.get("geo", {})
                row = {
                    # identification
                    "ip":            s["ip"],
                    # geo fields
                    "country":       geo.get("country", ""),
                    "country_name":  geo.get("country_name", ""),
                    "region":        geo.get("region", ""),
                    "city":          geo.get("city", ""),
                    "isp":           geo.get("isp", "") or geo.get("asn_org", ""),
                    "asn":           geo.get("asn", 0),
                    "asn_org":       geo.get("asn_org", ""),
                    "latitude":      geo.get("latitude", 0.0),
                    "longitude":     geo.get("longitude", 0.0),
                    "timezone":      geo.get("timezone", ""),
                    "country_risk":  geo.get("country_risk", 0),
                    # threat intel tags
                    "is_tor":        geo.get("is_tor", False),
                    "is_vpn":        geo.get("is_vpn", False),
                    "is_private":    geo.get("is_private", False),
                    "is_loopback":   geo.get("is_loopback", False),
                    "cloud_provider":geo.get("cloud_provider", ""),
                    # runtime stats
                    "packet_count":  s.get("packet_count", 0),
                    "attack_count":  s.get("attack_count", 0),
                    "threat_score":  round(s.get("threat_score", 0.0), 1),
                    "threat_status": s.get("threat_status", "CLEAN"),
                    "is_blocked":    s.get("is_blocked", False),
                    "attack_types":  s.get("attack_types", []),
                    "first_seen":    s.get("first_seen", ""),
                    "last_seen":     s.get("last_seen", ""),
                }
                ip_table.append(row)

            # ── 1b. Fallback: if in-memory is empty, pull from DB ─────────────
            # This handles the window between startup and the first packet arriving.
            if not ip_table and self.geo_db:
                try:
                    db_rows = self.geo_db.get_all(limit=200)
                    if db_rows:
                        log.info("[GeoFlush] In-memory empty — using %d DB rows", len(db_rows))
                        ip_table = db_rows
                except Exception as fb_exc:
                    log.warning("[GeoFlush] DB fallback query failed: %s", fb_exc)

            # Sort by threat_score desc for the dashboard table
            ip_table.sort(key=lambda r: r.get("threat_score", 0), reverse=True)

            # ── 2. Aggregates from DB (updated by background flush thread) ────
            country_map = cloud_summary = top_attackers = tor_ips = blocked_geo = []
            if self.geo_db:
                try:
                    country_map   = self.geo_db.get_country_summary()
                    cloud_summary = self.geo_db.get_cloud_summary()
                    top_attackers = self.geo_db.get_top_attackers(20)
                    tor_ips       = self.geo_db.get_tor_ips()
                    blocked_geo   = self.geo_db.get_blocked_geo()
                except Exception as db_exc:
                    log.warning(f"[GeoFlush] DB aggregate query failed: {db_exc}")

            payload = {
                "ip_table":       ip_table[:200],
                "country_map":    country_map,
                "cloud_summary":  cloud_summary,
                "top_attackers":  top_attackers,
                "tor_ips":        tor_ips,
                "blocked_geo":    blocked_geo,
            }

            ip_count      = len(ip_table)
            country_count = len(country_map)
            log.info(
                f"[GeoFlush] Payload ready — IPs: {ip_count}, "
                f"countries: {country_count}, "
                f"tor: {len(tor_ips)}, blocked: {len(blocked_geo)}"
            )

            # ── 3. Inject into dashboard via window.ingestGeoData ─────────────
            try:
                # ensure_ascii=True: all non-ASCII characters are \uXXXX-escaped so
                # the JSON string is always safe to splice into a JS source string,
                # even when QWebEngine's JS parser runs in strict/ASCII mode.
                payload_json = json.dumps(payload, ensure_ascii=True, default=str)
            except Exception as ser_exc:
                log.error("[GeoFlush] JSON serialisation error: %s", ser_exc)
                return

            # Browser console debug line (visible in QtWebEngine DevTools)
            # Note: keep this string pure ASCII — non-ASCII chars in runJavaScript
            # source strings can trigger a SyntaxError in Chromium's JS parser.
            debug_js = (
                "console.log('[GeoIntel] _flush_geo -> "
                f"{ip_count} IPs / {country_count} countries / "
                f"{len(tor_ips)} TOR / {len(blocked_geo)} blocked');"
            )
            self._js(debug_js)

            # Main data push — payload_json is guaranteed ASCII-safe above.
            # Also call _geoInitMap() so the Overview GeoIP globe stays initialised
            # while live telemetry is pushed from the backend.
            self._js(
                f"if(window.ingestGeoData) window.ingestGeoData({payload_json});"
                f"if(window._geoInitMap) window._geoInitMap();"
            )
            log.info(
                "[GeoFlush] window.ingestGeoData called — %d IPs pushed to dashboard",
                ip_count
            )

        except Exception as exc:
            log.error(f"[GeoFlush] Unhandled error in _flush_geo: {exc}",
                      exc_info=True)

    def closeEvent(self, event):
        self.altron_endpoint_worker.stop(timeout_seconds=5)
        self.altron_honeypot.stop()
        self.sentinel_agents.stop()
        self._stop()
        self.tray.hide()
        eve_log.close()
        # ── Geo Intelligence cleanup ──────────────────────────────────────────
        self._geo_closing = True   # prevent _flush_geo from touching closed DB
        if self._geo_timer if hasattr(self, '_geo_timer') else None:
            try: self._geo_timer.stop()
            except Exception: pass
        if self.ip_tracker:
            self.ip_tracker.stop()
        if self.geo_engine:
            self.geo_engine.close()
        if self.geo_db:
            self.geo_db.close()
        if getattr(self, "db", None):
            try:
                self.db.close()
            except Exception as exc:
                log.error("[Shutdown] Main database close failed: %s", exc,
                          exc_info=True)
        if not getattr(self, "_altron_task_running", False):
            try:
                self.altron_brain.close()
            except Exception as exc:
                log.error("[Shutdown] ULTRON intelligence stores close failed: %s", exc,
                          exc_info=True)
        event.accept()


# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    # ── Chromium / QWebEngine environment flags ──────────────────────────────
    #
    # These MUST be set before QApplication is created.
    # os.environ.setdefault is used so that a user who sets the variable in
    # their environment can still override individual flags if needed.
    #
    # ── FLAGS REMOVED (and why they caused bugs) ────────────────────────────
    #
    #  --disable-gpu-compositing
    #    Moved all compositing to the CPU raster thread.  Result: every live
    #    DOM update (feed rows, counters, chart bars) triggered a FULL software
    #    repaint of the entire viewport — far more expensive than GPU compositing.
    #    Also caused the nav bar and toast to flicker on every alert ingest.
    #    REMOVED.
    #
    #  --disable-features=CSSBackdropFilter
    #    Intended to reduce compositor layer count, but this feature flag also
    #    disables the stacking-context isolation path that Qt Chromium uses to
    #    anchor the native select popup z-order.  Removing this flag was
    #    necessary but not sufficient (the popup bug also requires CSS fixes).
    #    REMOVED.
    #
    # ── FLAGS KEPT ──────────────────────────────────────────────────────────
    #
    #  --no-sandbox
    #    Required on Windows for non-SYSTEM users and inside PyInstaller bundles
    #    where the renderer process cannot create its own sandbox.  Safe for a
    #    local desktop security tool.
    #
    #  --disable-smooth-scrolling
    #    Prevents scroll animation jitter during rapid DOM updates.  The live
    #    feed inserts rows at ~3s intervals; without this flag the viewport
    #    stutters as Qt tries to animate the scroll position.
    #
    # ── FLAGS ADDED ─────────────────────────────────────────────────────────
    #
    #  --disable-background-timer-throttling
    #    Without this, Chromium throttles setInterval/setTimeout to 1-Hz when
    #    the window is minimised or the tab is hidden.  The monitoring dashboard
    #    needs its JS timers to keep firing at full rate even when backgrounded.
    #
    #  --disable-renderer-backgrounding
    #    Keeps the renderer process at normal OS scheduling priority even when
    #    the Qt window loses focus.  Prevents alert ingestion lag when the user
    #    is working in another application.
    #
    #  --force-color-profile=srgb
    #    Locks the ICC colour profile to sRGB.  Without this, the dark theme
    #    colours can shift on wide-gamut displays or when Windows HDR is active,
    #    making greens look yellow and reds look orange.
    #
    #  --disable-features=UseOzonePlatform
    #    On Linux with Wayland, Qt may route the popup layer through the Wayland
    #    subsurface protocol instead of X11, which breaks popup z-ordering in
    #    the same way as the stacking-context bugs.  This flag forces X11/XCB
    #    compositing regardless of the display server.  Safe on Windows too
    #    (the flag is a no-op there).
    #
    os.environ.setdefault(
        "QTWEBENGINE_CHROMIUM_FLAGS",
        "--no-sandbox "
        "--disable-smooth-scrolling "
        "--disable-background-timer-throttling "
        "--disable-renderer-backgrounding "
        "--force-color-profile=srgb "
        "--disable-features=UseOzonePlatform"
    )
    _launch_t0 = time.perf_counter()
    app = QApplication(sys.argv)
    log.info("[StartupTiming] QApplication created: %.3fs", time.perf_counter() - _launch_t0)
    app.setApplicationName("IPDS Pro")
    app.setStyle("Fusion")
    win = IPDSWindow()
    log.info("[StartupTiming] Main window constructed: %.3fs", time.perf_counter() - _launch_t0)
    win.show()
    log.info("[StartupTiming] Main window show() called: %.3fs", time.perf_counter() - _launch_t0)
    sys.exit(app.exec())
