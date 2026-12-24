"""SQLite schema-version checks and verified online backup/restore helpers."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path


def check_schema_version(connection: sqlite3.Connection, expected: int, name: str) -> int:
    """Reject databases created by a newer application before changing them."""
    current = int(connection.execute("PRAGMA user_version").fetchone()[0])
    if current > int(expected):
        raise RuntimeError(
            f"{name} schema version {current} is newer than supported version {expected}."
        )
    return current


def set_schema_version(connection: sqlite3.Connection, version: int) -> None:
    """Set SQLite's application schema version using a validated integer."""
    version = int(version)
    if version < 0:
        raise ValueError("SQLite schema version cannot be negative.")
    connection.execute(f"PRAGMA user_version={version}")


def verify_sqlite_database(path: str | os.PathLike[str]) -> str:
    """Run SQLite integrity_check on an existing database without modifying it."""
    target = Path(path).expanduser()
    if target.is_symlink() or not target.is_file():
        raise ValueError("Database verification requires an existing regular file.")
    connection = sqlite3.connect(target.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        result = connection.execute("PRAGMA integrity_check").fetchone()
        status = str(result[0]) if result else "no-result"
        if status.lower() != "ok":
            raise sqlite3.DatabaseError(f"SQLite integrity check failed: {status}")
        return status
    finally:
        connection.close()


def backup_sqlite_database(
    source: sqlite3.Connection, destination: str | os.PathLike[str]
) -> Path:
    """Create an atomic, integrity-checked backup using SQLite's online backup API."""
    target = Path(destination).expanduser()
    if target.is_symlink():
        raise ValueError("Backup destination cannot be a symbolic link.")
    target.parent.mkdir(parents=True, exist_ok=True)
    target = target.resolve()
    source_rows = source.execute("PRAGMA database_list").fetchall()
    source_path = next((row[2] for row in source_rows if row[1] == "main"), "")
    if source_path and Path(source_path).resolve() == target:
        raise ValueError("Backup destination must differ from the source database.")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    backup_connection = None
    try:
        backup_connection = sqlite3.connect(str(temporary))
        source.backup(backup_connection)
        result = backup_connection.execute("PRAGMA integrity_check").fetchone()
        if not result or str(result[0]).lower() != "ok":
            raise sqlite3.DatabaseError("New SQLite backup failed integrity_check.")
        backup_connection.close()
        backup_connection = None
        os.replace(temporary, target)
        if os.name == "posix":
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        return target
    finally:
        if backup_connection is not None:
            backup_connection.close()
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def restore_sqlite_database(
    backup_path: str | os.PathLike[str], target: sqlite3.Connection
) -> None:
    """Restore a verified backup into an already-open target connection.

    Callers must stop writers and ensure no other connections are using the
    target database before invoking this operation.
    """
    source_path = Path(backup_path).expanduser()
    if source_path.is_symlink() or not source_path.is_file():
        raise ValueError("Restore source must be an existing regular backup file.")
    target_rows = target.execute("PRAGMA database_list").fetchall()
    target_path = next((row[2] for row in target_rows if row[1] == "main"), "")
    if target_path and Path(target_path).resolve() == source_path.resolve():
        raise ValueError("Restore source and target database must differ.")

    source = sqlite3.connect(
        source_path.resolve().as_uri() + "?mode=ro", uri=True
    )
    try:
        integrity = source.execute("PRAGMA integrity_check").fetchone()
        if not integrity or str(integrity[0]).lower() != "ok":
            raise sqlite3.DatabaseError("Restore source failed integrity_check.")
        source.backup(target)
        target_integrity = target.execute("PRAGMA integrity_check").fetchone()
        if not target_integrity or str(target_integrity[0]).lower() != "ok":
            raise sqlite3.DatabaseError("Restored database failed integrity_check.")
    finally:
        source.close()
