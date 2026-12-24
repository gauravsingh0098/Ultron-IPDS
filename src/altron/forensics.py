"""Evidence integrity, chain-of-custody manifests and bounded JSONL timelines."""
from __future__ import annotations

import hashlib
import json
from itertools import islice
import os
import re
from datetime import datetime, timezone
from pathlib import Path


MAX_MANIFEST_FILE_BYTES = 100_000_000
MAX_MANIFEST_TOTAL_BYTES = 500_000_000


def _safe_summary(value):
    text = str(value or "")
    text = re.sub(
        r"(?i)(authorization\s*[:=]\s*(?:basic|bearer)\s+)[^\s,;]+",
        r"\1[REDACTED]", text,
    )
    text = re.sub(
        r"(?i)(password|passwd|pwd|token|api[_-]?key|client[_-]?secret|secret)\s*[:=]\s*[^&\s,;]+",
        r"\1=[REDACTED]", text,
    )
    text = re.sub(r"(?i)(cookie|set-cookie)\s*:\s*[^\r\n]+", r"\1: [REDACTED]", text)
    return text[:240]


class EvidenceVault:
    def __init__(self, root="evidence"):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            try:
                os.chmod(self.root, 0o700)
            except OSError:
                pass

    def _resolve_file(self, raw):
        candidate = Path(str(raw))
        if not candidate.is_absolute():
            candidate = self.root / candidate
        if candidate.is_symlink() or not candidate.is_file():
            raise ValueError("not a regular evidence file")
        resolved = candidate.resolve(strict=True)
        relative = resolved.relative_to(self.root)
        return resolved, relative

    @staticmethod
    def _hash_file(path, max_bytes=MAX_MANIFEST_FILE_BYTES):
        digest, size = hashlib.sha256(), 0
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError("evidence file exceeds the manifest hashing size limit")
                digest.update(chunk)
        return digest.hexdigest(), size

    def manifest(self, paths, case_id=None, collector="ULTRON", notes=""):
        if not isinstance(paths, (list, tuple)):
            raise ValueError("Evidence paths must be a list.")
        entries = []
        total_hashed_bytes = 0
        for raw in islice(paths, 100):
            try:
                resolved, relative = self._resolve_file(raw)
                before = resolved.stat()
                if before.st_size > MAX_MANIFEST_FILE_BYTES:
                    raise ValueError("evidence file exceeds the manifest hashing size limit")
                if total_hashed_bytes + before.st_size > MAX_MANIFEST_TOTAL_BYTES:
                    raise ValueError("manifest total hashing budget would be exceeded")
                digest, size = self._hash_file(resolved, MAX_MANIFEST_FILE_BYTES)
                after = resolved.stat()
                if (before.st_size, before.st_mtime_ns, before.st_ino) != (
                    after.st_size, after.st_mtime_ns, after.st_ino
                ) or size != after.st_size:
                    raise OSError("file changed while it was being hashed")
                total_hashed_bytes += size
                entries.append({
                    "path": str(relative),
                    "status": "hashed",
                    "size_bytes": size,
                    "modified_at": datetime.fromtimestamp(
                        after.st_mtime, timezone.utc
                    ).isoformat(),
                    "sha256": digest,
                })
            except (OSError, ValueError) as exc:
                entries.append({
                    "path": str(raw)[:300],
                    "status": "rejected",
                    "reason": str(exc)[:160],
                })

        collected_at = datetime.now(timezone.utc).isoformat()
        result = {
            "schema_version": 2,
            "collected_at": collected_at,
            "case_id": str(case_id or "")[:80],
            "collector": str(collector or "ULTRON")[:80],
            "notes": str(notes or "")[:500],
            "algorithm": "SHA-256",
            "entries": entries,
            "limits": {
                "max_files": 100,
                "max_file_bytes": MAX_MANIFEST_FILE_BYTES,
                "max_total_bytes": MAX_MANIFEST_TOTAL_BYTES,
            },
            "integrity_note": "Hashes support integrity verification; they do not prove authenticity or maliciousness.",
        }
        target = self.root / ("manifest-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".json")
        temporary = target.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(result, indent=2), encoding="utf-8")
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, target)
        result["manifest_path"] = str(target)
        return result

    def verify_manifest(self, manifest_path):
        try:
            resolved, _ = self._resolve_file(manifest_path)
            manifest = json.loads(resolved.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            raise ValueError("Manifest is unavailable or invalid.") from None
        entries = manifest.get("entries") if isinstance(manifest, dict) else None
        if not isinstance(entries, list):
            raise ValueError("Manifest entries are invalid.")
        checks = []
        for entry in entries[:100]:
            if not isinstance(entry, dict) or entry.get("status") != "hashed":
                continue
            try:
                evidence, relative = self._resolve_file(entry.get("path", ""))
                digest, size = self._hash_file(evidence, MAX_MANIFEST_FILE_BYTES)
                checks.append({
                    "path": str(relative),
                    "valid": digest == entry.get("sha256") and size == entry.get("size_bytes"),
                })
            except (OSError, ValueError):
                checks.append({"path": str(entry.get("path", ""))[:300], "valid": False})
        return {"manifest_path": str(resolved), "verified": bool(checks) and all(x["valid"] for x in checks),
                "checked": len(checks), "checks": checks}

    def timeline_jsonl(self, paths, max_lines=20000, max_file_bytes=10_000_000):
        """Extract a safe, bounded event timeline from JSONL evidence files."""
        if not isinstance(paths, (list, tuple)):
            raise ValueError("Timeline paths must be a list.")
        max_lines = max(1, min(50000, int(max_lines)))
        max_file_bytes = max(1024, min(50_000_000, int(max_file_bytes)))
        events, rejected = [], []
        lines_seen = 0
        for raw in islice(paths, 50):
            try:
                resolved, relative = self._resolve_file(raw)
                if resolved.stat().st_size > max_file_bytes:
                    raise ValueError("file exceeds timeline size limit")
                with resolved.open("r", encoding="utf-8", errors="replace") as fh:
                    for line_number, line in enumerate(fh, 1):
                        lines_seen += 1
                        if lines_seen > max_lines:
                            break
                        try:
                            record = json.loads(line)
                        except (ValueError, TypeError):
                            continue
                        if not isinstance(record, dict):
                            continue
                        raw_time = next((record.get(key) for key in
                                         ("timestamp", "@timestamp", "time", "ts", "created_at")
                                         if record.get(key) is not None), None)
                        timestamp = None
                        if isinstance(raw_time, (int, float)) and not isinstance(raw_time, bool):
                            value = raw_time / 1000 if raw_time > 10_000_000_000 else raw_time
                            try:
                                timestamp = datetime.fromtimestamp(value, timezone.utc).isoformat()
                            except (OverflowError, OSError, ValueError):
                                timestamp = None
                        elif isinstance(raw_time, str):
                            try:
                                parsed = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
                                if parsed.tzinfo is None:
                                    parsed = parsed.replace(tzinfo=timezone.utc)
                                timestamp = parsed.astimezone(timezone.utc).isoformat()
                            except ValueError:
                                timestamp = None
                        if not timestamp:
                            continue
                        events.append({
                            "timestamp": timestamp,
                            "source_file": str(relative),
                            "line": line_number,
                            "event_type": str(record.get("event_type") or record.get("event") or
                                              record.get("category") or record.get("type") or "event")[:80],
                            "source_ip": str(record.get("source_ip") or record.get("src_ip") or
                                             record.get("src") or "")[:64],
                            "summary": _safe_summary(record.get("message") or record.get("msg") or
                                                     record.get("signature") or record.get("action") or "Recorded event"),
                        })
                if lines_seen > max_lines:
                    break
            except (OSError, ValueError) as exc:
                rejected.append({"path": str(raw)[:300], "reason": str(exc)[:160]})
        events.sort(key=lambda item: (item["timestamp"], item["source_file"], item["line"]))
        return {"events": events[:max_lines], "event_count": len(events),
                "lines_examined": min(lines_seen, max_lines), "rejected": rejected,
                "ordering": "ascending_utc", "raw_payloads_exposed": False}
