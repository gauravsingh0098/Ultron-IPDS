"""SQLite schema version and backup/restore lifecycle tests."""

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from altron.case_memory import CaseMemoryStore
from altron.correlation_store import CorrelationStore
from altron.endpoint_intel import EndpointEventStore
from altron.incident_store import IncidentStore
from altron.sqlite_safety import (
    backup_sqlite_database,
    restore_sqlite_database,
    verify_sqlite_database,
)
from altron.threat_intel import ThreatIntelStore
from network.geo_intelligence import GeoDatabase


class SQLiteSchemaVersionTests(unittest.TestCase):
    def test_all_persistent_stores_record_schema_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = {
                "incident": str(Path(directory) / "incident.sqlite3"),
                "correlation": str(Path(directory) / "correlation.sqlite3"),
                "case": str(Path(directory) / "case.sqlite3"),
                "endpoint": str(Path(directory) / "endpoint.sqlite3"),
                "threat": str(Path(directory) / "threat.sqlite3"),
                "geo": str(Path(directory) / "geo.sqlite3"),
            }
            incident = IncidentStore(paths["incident"])
            correlation = CorrelationStore(paths["correlation"])
            case = CaseMemoryStore(paths["case"])
            endpoint = EndpointEventStore(paths["endpoint"])
            threat = ThreatIntelStore(paths["threat"])
            geo = GeoDatabase(paths["geo"])
            try:
                connections = {
                    "incident": incident._conn,
                    "correlation": correlation._connect(),
                    "case": case._connect(),
                    "endpoint": endpoint._connect(),
                    "threat": threat._connect(),
                    "geo": geo._conn,
                }
                for name, connection in connections.items():
                    with self.subTest(store=name):
                        self.assertEqual(
                            connection.execute("PRAGMA user_version").fetchone()[0],
                            1,
                        )
                for name in ("correlation", "case", "endpoint", "threat"):
                    connections[name].close()
            finally:
                incident.close()
                geo.close()

    def test_stores_reject_newer_schema_versions_without_downgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "future.sqlite3")
            connection = sqlite3.connect(path)
            connection.execute("PRAGMA user_version=99")
            connection.commit()
            connection.close()
            with self.assertRaises(RuntimeError):
                ThreatIntelStore(path)
            check = sqlite3.connect(path)
            try:
                self.assertEqual(check.execute("PRAGMA user_version").fetchone()[0], 99)
            finally:
                check.close()

    def test_connection_scoped_stores_reject_broken_memory_mode(self):
        with self.assertRaises(ValueError):
            CaseMemoryStore(":memory:")
        with self.assertRaises(ValueError):
            ThreatIntelStore(":memory:")

    def test_incident_and_geo_stores_reject_newer_schemas_without_leaking_connections(self):
        with tempfile.TemporaryDirectory() as directory:
            incident_path = Path(directory) / "future-incident.sqlite3"
            geo_path = Path(directory) / "future-geo.sqlite3"
            for path in (incident_path, geo_path):
                connection = sqlite3.connect(path)
                connection.execute("PRAGMA user_version=99")
                connection.commit()
                connection.close()
            with self.assertRaises(RuntimeError):
                IncidentStore(str(incident_path))
            with self.assertRaises(RuntimeError):
                GeoDatabase(str(geo_path))
            for path in (incident_path, geo_path):
                connection = sqlite3.connect(path)
                try:
                    self.assertEqual(
                        connection.execute("PRAGMA user_version").fetchone()[0], 99
                    )
                finally:
                    connection.close()


class SQLiteBackupRestoreTests(unittest.TestCase):
    def test_online_backup_and_restore_preserve_committed_data(self):
        with tempfile.TemporaryDirectory() as directory:
            source_path = Path(directory) / "source.sqlite3"
            backup_path = Path(directory) / "backup.sqlite3"
            target_path = Path(directory) / "target.sqlite3"
            source = sqlite3.connect(source_path)
            target = sqlite3.connect(target_path)
            try:
                source.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, value TEXT)")
                source.execute("INSERT INTO events(value) VALUES ('committed')")
                source.commit()
                created = backup_sqlite_database(source, backup_path)
                self.assertEqual(created, backup_path.resolve())
                self.assertEqual(verify_sqlite_database(backup_path), "ok")
                target.execute("CREATE TABLE old_data (value TEXT)")
                target.commit()
                restore_sqlite_database(backup_path, target)
                row = target.execute("SELECT value FROM events").fetchone()
                self.assertEqual(row[0], "committed")
                self.assertEqual(target.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                source.close()
                target.close()

    def test_backup_refuses_overwriting_its_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source.sqlite3"
            connection = sqlite3.connect(path)
            try:
                connection.execute("CREATE TABLE sample (value TEXT)")
                connection.commit()
                with self.assertRaises(ValueError):
                    backup_sqlite_database(connection, path)
            finally:
                connection.close()

    def test_backup_rejects_symbolic_link_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            source_path = Path(directory) / "source.sqlite3"
            real_path = Path(directory) / "real.sqlite3"
            link_path = Path(directory) / "link.sqlite3"
            connection = sqlite3.connect(source_path)
            try:
                connection.execute("CREATE TABLE sample (value TEXT)")
                connection.commit()
                sqlite3.connect(real_path).close()
                link_path.symlink_to(real_path)
                with self.assertRaises(ValueError):
                    backup_sqlite_database(connection, link_path)
            finally:
                connection.close()

    def test_verification_rejects_missing_or_invalid_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                verify_sqlite_database(Path(directory) / "missing.sqlite3")
            text_file = Path(directory) / "not-a-db.txt"
            text_file.write_text("not sqlite", encoding="utf-8")
            with self.assertRaises(sqlite3.DatabaseError):
                verify_sqlite_database(text_file)


if __name__ == "__main__":
    unittest.main()
