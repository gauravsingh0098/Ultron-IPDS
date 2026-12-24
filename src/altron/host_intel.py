"""Read-only, bounded endpoint inventory for ULTRON investigations."""
from __future__ import annotations

import platform
from datetime import datetime, timezone


class HostTelemetryCollector:
    """Collect minimal process snapshots and in-memory process change deltas."""

    def __init__(self):
        self._previous_processes = None
        self._previous_snapshot_complete = False

    @staticmethod
    def _process_map(snapshot):
        items = snapshot.get("processes", []) if isinstance(snapshot, dict) else []
        return {
            (int(item.get("pid", 0)), item.get("created_at")): {
                "pid": int(item.get("pid", 0)),
                "name": str(item.get("name", "unknown"))[:120],
                "status": str(item.get("status", "unknown"))[:32],
                "created_at": item.get("created_at"),
            }
            for item in items if isinstance(item, dict) and item.get("pid")
        }

    def collect_process_delta(self, limit=100):
        """Compare a bounded process snapshot with the previous in-memory snapshot."""
        current = self.collect_snapshot(limit=limit)
        if not current.get("available"):
            return {**current, "delta_state": "unavailable",
                    "new_processes": [], "ended_processes": [], "changed_processes": []}
        current_map = self._process_map(current)
        previous_map = self._previous_processes
        previous_complete = self._previous_snapshot_complete
        current_complete = not bool(current.get("truncated", True))
        self._previous_processes = current_map
        self._previous_snapshot_complete = current_complete
        if previous_map is None:
            return {**current, "delta_state": "baseline" if current_complete else "incomplete_baseline",
                    "new_processes": [], "ended_processes": [], "changed_processes": [],
                    "delta_note": "First snapshot establishes an in-memory baseline; no historical changes are inferred."}
        if not previous_complete or not current_complete:
            return {
                **current,
                "delta_state": "incomplete",
                "new_processes": [],
                "ended_processes": [],
                "changed_processes": [],
                "delta_note": "At least one process snapshot was truncated or incomplete; changes are withheld to avoid false process-start/exit claims.",
            }
        new_keys = current_map.keys() - previous_map.keys()
        ended_keys = previous_map.keys() - current_map.keys()
        shared = current_map.keys() & previous_map.keys()
        changed = [
            {"pid": key[0], "name": current_map[key]["name"],
             "previous_status": previous_map[key]["status"],
             "current_status": current_map[key]["status"]}
            for key in shared if current_map[key]["status"] != previous_map[key]["status"]
        ]
        return {
            **current,
            "delta_state": "compared",
            "new_processes": [current_map[key] for key in sorted(new_keys)][:100],
            "ended_processes": [previous_map[key] for key in sorted(ended_keys)][:100],
            "changed_processes": changed[:100],
            "delta_note": "Deltas compare only the last two in-memory snapshots and are lost when the application restarts.",
        }

    def collect_snapshot(self, limit=100):
        try:
            limit = int(limit)
        except (TypeError, ValueError, OverflowError):
            raise ValueError("Process limit must be an integer.") from None
        limit = max(1, min(250, limit))
        try:
            import psutil
        except ImportError:
            return {
                "available": False,
                "platform": platform.system().lower(),
                "reason": "psutil is not installed; endpoint inventory is unavailable.",
                "analysis_only": True,
            }

        processes = []
        inaccessible = 0
        try:
            total = len(psutil.pids())
        except Exception:
            total = None

        for process in psutil.process_iter(attrs=["pid", "name", "status", "create_time", "ppid"]):
            if len(processes) >= limit:
                break
            try:
                info = process.info
                parent_name = ""
                parent_pid = int(info.get("ppid") or 0)
                if parent_pid > 0:
                    try:
                        parent_name = str(psutil.Process(parent_pid).name() or "")[:120]
                    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                        parent_name = ""
                processes.append({
                    "pid": int(info.get("pid") or 0),
                    "name": str(info.get("name") or "unknown")[:120],
                    "parent_name": parent_name,
                    "status": str(info.get("status") or "unknown")[:32],
                    "created_at": (
                        datetime.fromtimestamp(float(info["create_time"]), timezone.utc).isoformat()
                        if info.get("create_time") is not None else None
                    ),
                })
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError, ValueError):
                inaccessible += 1

        processes.sort(key=lambda item: item["pid"])
        try:
            memory = psutil.virtual_memory()
            memory_summary = {
                "total_bytes": int(memory.total),
                "available_bytes": int(memory.available),
                "percent_used": float(memory.percent),
            }
        except Exception:
            memory_summary = None

        return {
            "available": True,
            "platform": platform.system().lower(),
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "total_processes": total,
            "returned_processes": len(processes),
            "truncated": total is None or total > len(processes),
            "inaccessible_processes": inaccessible,
            "processes": processes,
            "memory": memory_summary,
            "analysis_only": True,
            "privacy": "Command lines, environment variables, usernames, executable paths and file contents are not collected.",
            "limitations": [
                "This is an inventory snapshot, not proof that a process is malicious.",
                "Permission restrictions may hide protected processes.",
                "No process termination, service control or host modification is available.",
            ],
        }
