import json
import os
import socket
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

from altron.endpoint_intel import EndpointEventStore, EndpointIntelligence, FileIntegrityMonitor


def process(pid, name, status="running", created_at=None):
    return {
        "pid": pid,
        "name": name,
        "status": status,
        "created_at": created_at or f"2026-12-23T00:00:{pid:02d}+00:00",
    }


def snapshot(processes, truncated=False, inaccessible=0):
    return {
        "available": True,
        "truncated": truncated,
        "inaccessible_processes": inaccessible,
        "processes": processes,
    }


class EndpointProcessHistoryTests(unittest.TestCase):
    def test_persistent_process_deltas_survive_store_recreation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "endpoint.sqlite3")
            first_store = EndpointEventStore(path)
            baseline = first_store.record_process_snapshot(snapshot([
                process(10, "alpha"), process(20, "beta")
            ]))
            self.assertEqual(baseline["state"], "baseline")

            reopened = EndpointEventStore(path)
            result = reopened.record_process_snapshot(snapshot([
                process(10, "alpha", "sleeping"), process(30, "gamma")
            ]))
            self.assertEqual(result["state"], "compared")
            self.assertEqual([item["pid"] for item in result["new_processes"]], [30])
            self.assertEqual([item["pid"] for item in result["ended_processes"]], [20])
            self.assertEqual(result["changed_processes"][0]["pid"], 10)
            self.assertEqual(len(reopened.history()["events"]), 3)

    def test_incomplete_snapshot_does_not_mutate_baseline_or_claim_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            store = EndpointEventStore(str(Path(directory) / "endpoint.sqlite3"))
            store.record_process_snapshot(snapshot([process(10, "alpha")]))
            incomplete = store.record_process_snapshot(snapshot([], truncated=True))
            self.assertEqual(incomplete["state"], "incomplete")
            self.assertEqual(incomplete["ended_processes"], [])
            next_scan = store.record_process_snapshot(snapshot([
                process(10, "alpha"), process(20, "beta")
            ]))
            self.assertEqual([item["pid"] for item in next_scan["new_processes"]], [20])
            self.assertEqual(next_scan["ended_processes"], [])

    def test_inaccessible_or_malformed_processes_make_snapshot_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            store = EndpointEventStore(str(Path(directory) / "endpoint.sqlite3"))
            store.record_process_snapshot(snapshot([process(10, "alpha")]))
            result = store.record_process_snapshot(snapshot(
                [process(10, "alpha")], inaccessible=1
            ))
            self.assertEqual(result["state"], "incomplete")
            malformed = store.record_process_snapshot(snapshot([
                {"pid": 10, "name": "alpha", "status": "running"}
            ]))
            self.assertEqual(malformed["state"], "incomplete")

    def test_endpoint_scan_exposes_sanitized_process_observations_for_detection(self):
        class FakeHost:
            def collect_snapshot(self, limit=100):
                return {
                    "available": True, "platform": "linux",
                    "collected_at": "2026-12-24T10:00:00Z",
                    "processes": [{
                        "pid": 42, "name": "powershell.exe",
                        "parent_name": "winword.exe", "status": "running",
                        "created_at": "2026-12-24T09:59:00Z",
                    }],
                }
        with tempfile.TemporaryDirectory() as directory:
            store = EndpointEventStore(str(Path(directory) / "endpoint.sqlite3"))
            result = EndpointIntelligence(FakeHost(), store).scan_processes()
        observation = result["process_observations"][0]
        self.assertEqual(observation["process_name"], "powershell.exe")
        self.assertEqual(observation["parent_process"], "winword.exe")
        self.assertTrue(observation["event_id"].startswith("process-"))
        self.assertNotIn("pid", observation)
        self.assertNotIn("executable_path", str(result))

    def test_pid_reuse_is_distinguished_by_creation_time(self):
        with tempfile.TemporaryDirectory() as directory:
            store = EndpointEventStore(str(Path(directory) / "endpoint.sqlite3"))
            store.record_process_snapshot(snapshot([
                process(55, "worker", created_at="created-A")
            ]))
            result = store.record_process_snapshot(snapshot([
                process(55, "worker", created_at="created-B")
            ]))
            self.assertEqual(len(result["new_processes"]), 1)
            self.assertEqual(len(result["ended_processes"]), 1)


class EndpointNetworkSnapshotTests(unittest.TestCase):
    def test_socket_inventory_is_bounded_and_contains_metadata_only(self):
        try:
            import psutil
        except ImportError:
            self.skipTest("psutil is not installed")
        with tempfile.TemporaryDirectory() as directory:
            store = EndpointEventStore(str(Path(directory) / "endpoint.sqlite3"))
            connection = SimpleNamespace(
                family=socket.AF_INET,
                type=socket.SOCK_STREAM,
                laddr=SimpleNamespace(ip="127.0.0.1", port=8080),
                raddr=SimpleNamespace(ip="203.0.113.8", port=443),
                status="ESTABLISHED",
                pid=123,
            )
            with patch("psutil.net_connections", return_value=[connection, connection]):
                result = EndpointIntelligence(None, store).network_snapshot(limit=1)
        self.assertTrue(result["available"])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["total_connections"], 2)
        self.assertEqual(len(result["connections"]), 1)
        self.assertEqual(result["connections"][0]["remote_address"], "203.0.113.8")
        self.assertEqual(result["connections"][0]["pid"], 123)
        self.assertNotIn("cmdline", json.dumps(result).lower())


class FileIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "allowed"
        self.root.mkdir()
        self.store = EndpointEventStore(str(Path(self.temp.name) / "endpoint.sqlite3"))
        self.monitor = FileIntegrityMonitor(self.store, [str(self.root)], enabled=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_first_scan_baselines_and_later_scan_detects_hash_change(self):
        target = self.root / "settings.ini"
        target.write_text("mode=normal\n", encoding="utf-8")
        first = self.monitor.scan(["."])
        self.assertTrue(first["complete"])
        self.assertEqual(first["changes"], [])
        unchanged = self.monitor.scan(["."])
        self.assertEqual(unchanged["changes"], [])
        target.write_text("mode=modified\n", encoding="utf-8")
        changed = self.monitor.scan(["."])
        self.assertEqual([item["event_type"] for item in changed["changes"]], ["file_modified"])
        self.assertNotEqual(
            changed["changes"][0]["details"]["old_sha256"],
            changed["changes"][0]["details"]["new_sha256"],
        )
        self.assertNotIn("mode=modified", json.dumps(changed))
        (self.root / "new.ini").write_text("new", encoding="utf-8")
        added = self.monitor.scan(["."])
        self.assertEqual([item["event_type"] for item in added["changes"]], ["file_added"])

    def test_directory_scan_detects_deletion_only_after_complete_scan(self):
        folder = self.root / "critical"
        folder.mkdir()
        target = folder / "policy.json"
        target.write_text('{"enabled":true}', encoding="utf-8")
        self.monitor.scan(["critical"])
        target.unlink()
        result = self.monitor.scan(["critical"])
        self.assertTrue(result["complete"])
        self.assertEqual([item["event_type"] for item in result["changes"]], ["file_deleted"])

    def test_incomplete_scan_never_claims_file_deletion(self):
        folder = self.root / "critical"
        folder.mkdir()
        target = folder / "policy.json"
        target.write_text("safe", encoding="utf-8")
        self.monitor.scan(["critical"])
        target.unlink()
        (folder / "link").symlink_to(self.root)
        result = self.monitor.scan(["critical"])
        self.assertFalse(result["complete"])
        self.assertNotIn("file_deleted", [item["event_type"] for item in result["changes"]])

    def test_parent_traversal_and_symlinks_are_rejected(self):
        outside = Path(self.temp.name) / "outside.txt"
        outside.write_text("private", encoding="utf-8")
        traversal = self.monitor.scan(["../outside.txt"])
        self.assertEqual(traversal["scanned_files"], 0)
        self.assertTrue(traversal["rejected"])
        link = self.root / "outside-link"
        link.symlink_to(outside)
        symlink = self.monitor.scan(["outside-link"])
        self.assertEqual(symlink["scanned_files"], 0)
        self.assertTrue(symlink["rejected"])

    def test_file_size_and_file_count_limits_are_enforced(self):
        (self.root / "large.bin").write_bytes(b"x" * 2048)
        too_large = self.monitor.scan(["large.bin"], max_file_bytes=1024)
        self.assertEqual(too_large["scanned_files"], 0)
        self.assertFalse(too_large["complete"])
        (self.root / "a.txt").write_text("a", encoding="utf-8")
        (self.root / "b.txt").write_text("b", encoding="utf-8")
        bounded = self.monitor.scan(["."], max_files=1)
        self.assertTrue(bounded["truncated"])
        self.assertFalse(bounded["complete"])

    def test_multiple_roots_allow_path_to_exist_in_only_one_root(self):
        second = Path(self.temp.name) / "second"
        second.mkdir()
        (second / "only-here.txt").write_text("value", encoding="utf-8")
        monitor = FileIntegrityMonitor(self.store, [str(self.root), str(second)], enabled=True)
        result = monitor.scan(["only-here.txt"])
        self.assertTrue(result["complete"])
        self.assertEqual(result["scanned_files"], 1)

    def test_disabled_monitor_does_not_read_any_file(self):
        disabled = FileIntegrityMonitor(self.store, [str(self.root)], enabled=False)
        result = disabled.scan(["settings.ini"])
        self.assertFalse(result["available"])
        self.assertEqual(result["scanned_files"], 0)

    def test_total_byte_budget_limits_hashing_and_suppresses_deletions(self):
        (self.root / "a.bin").write_bytes(b"a" * 600_000)
        (self.root / "b.bin").write_bytes(b"b" * 600_000)
        result = self.monitor.scan(
            ["."], max_file_bytes=1_000_000, max_total_bytes=1_000_000
        )
        self.assertTrue(result["truncated"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["bytes_hashed"], 600_000)
        self.assertEqual(result["scanned_files"], 1)

    def test_integrity_baseline_capacity_is_bounded_and_reported(self):
        (self.root / "a.txt").write_text("a", encoding="utf-8")
        (self.root / "b.txt").write_text("b", encoding="utf-8")
        original = EndpointEventStore.MAX_BASELINE_FILES
        EndpointEventStore.MAX_BASELINE_FILES = 1
        try:
            result = self.monitor.scan(["."])
            self.assertTrue(result["baseline_capacity_reached"])
            self.assertFalse(result["complete"])
            self.assertEqual(result["scanned_files"], 1)
        finally:
            EndpointEventStore.MAX_BASELINE_FILES = original

    def test_integrity_root_rejects_symlinked_parent_components(self):
        real_root = Path(self.temp.name) / "real-root"
        (real_root / "nested").mkdir(parents=True)
        alias = Path(self.temp.name) / "alias-root"
        alias.symlink_to(real_root, target_is_directory=True)
        monitor = FileIntegrityMonitor(
            self.store, [str(alias / "nested")], enabled=True
        )
        self.assertEqual(monitor.roots, [])

    def test_config_requires_explicit_enablement_and_roots(self):
        config = Path(self.temp.name) / "integrity.json"
        config.write_text(json.dumps({
            "enabled": False, "allowed_roots": [str(self.root)]
        }), encoding="utf-8")
        disabled = FileIntegrityMonitor.from_config(self.store, str(config))
        self.assertFalse(disabled.enabled)
        config.write_text(json.dumps({
            "enabled": True, "allowed_roots": [str(self.root)]
        }), encoding="utf-8")
        enabled = FileIntegrityMonitor.from_config(self.store, str(config))
        self.assertTrue(enabled.enabled)
        self.assertEqual(len(enabled.roots), 1)


if __name__ == "__main__":
    unittest.main()
