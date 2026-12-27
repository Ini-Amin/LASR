"""Versioned SQLite schema migrations.

The runner records applied versions in ``schema_migrations`` and executes each
pending migration inside an explicit transaction so a failing script leaves the
database at the last successful version.
"""
from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


class MigrationError(RuntimeError):
    """A migration set is invalid or a migration script failed."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str

    def __post_init__(self) -> None:
        if isinstance(self.version, bool) or not isinstance(self.version, int) \
                or self.version < 1:
            raise MigrationError("migration version must be a positive integer")
        if not str(self.name).strip():
            raise MigrationError("migration name is required")
        if not str(self.sql).strip():
            raise MigrationError("migration SQL is required")

    @property
    def checksum(self) -> str:
        return hashlib.sha256(str(self.sql).encode("utf-8")).hexdigest()


class MigrationRunner:
    def __init__(self, connection: sqlite3.Connection):
        self.connection = connection
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, "
            "name TEXT NOT NULL, "
            "applied_at TEXT NOT NULL, "
            "checksum TEXT)")
        columns = {str(row[1]) for row in self.connection.execute(
            "PRAGMA table_info(schema_migrations)").fetchall()}
        if "checksum" not in columns:
            self.connection.execute(
                "ALTER TABLE schema_migrations ADD COLUMN checksum TEXT")
        self.connection.commit()

    @staticmethod
    def _check_checksum(migration: Migration, stored: Any) -> None:
        if stored is not None and str(stored) \
                and str(stored) != migration.checksum:
            raise MigrationError(
                f"migration {migration.version} ({migration.name}) checksum "
                "mismatch: applied SQL differs from the current migration")

    def applied_versions(self) -> list[int]:
        rows = self.connection.execute(
            "SELECT version FROM schema_migrations ORDER BY version").fetchall()
        return [int(row[0]) for row in rows]

    @staticmethod
    def _validated(migrations: Iterable[Migration]) -> list[Migration]:
        ordered = sorted(migrations, key=lambda item: item.version)
        seen: set[int] = set()
        for migration in ordered:
            if migration.version in seen:
                raise MigrationError(
                    f"duplicate migration version {migration.version}")
            seen.add(migration.version)
        return ordered

    def pending(self, migrations: Iterable[Migration]) -> list[Migration]:
        ordered = self._validated(migrations)
        applied = set(self.applied_versions())
        return [item for item in ordered if item.version not in applied]

    @staticmethod
    def _split_statements(sql: str) -> list[str]:
        statements: list[str] = []
        buffer = ""
        for line in sql.splitlines(keepends=True):
            buffer += line
            if sqlite3.complete_statement(buffer):
                statement = buffer.strip().rstrip(";").strip()
                if statement:
                    statements.append(statement)
                buffer = ""
        leftover = buffer.strip().rstrip(";").strip()
        if leftover:
            statements.append(leftover)
        return statements

    def apply(self, migrations: Iterable[Migration]) -> list[Migration]:
        ordered = self._validated(migrations)
        applied: list[Migration] = []
        stored_checksums = {
            int(row[0]): row[1] for row in self.connection.execute(
                "SELECT version, checksum FROM schema_migrations").fetchall()}
        # Validate every already-applied migration before changing anything.
        for migration in ordered:
            if migration.version in stored_checksums:
                self._check_checksum(
                    migration, stored_checksums[migration.version])
        for migration in ordered:
            if migration.version in stored_checksums:
                continue
            now = datetime.now(timezone.utc).isoformat()
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                row = self.connection.execute(
                    "SELECT checksum FROM schema_migrations WHERE version=?",
                    (int(migration.version),)).fetchone()
                if row is not None:
                    self.connection.commit()
                    self._check_checksum(migration, row[0])
                    continue
                for statement in self._split_statements(migration.sql):
                    self.connection.execute(statement)
                self.connection.execute(
                    "INSERT INTO schema_migrations(version, name, applied_at, "
                    "checksum) VALUES (?, ?, ?, ?)",
                    (int(migration.version), migration.name, now,
                     migration.checksum))
                self.connection.commit()
            except sqlite3.Error as exc:
                try:
                    if self.connection.in_transaction:
                        self.connection.rollback()
                except sqlite3.Error:
                    pass
                raise MigrationError(
                    f"migration {migration.version} ({migration.name}) failed: {exc}"
                ) from exc
            stored_checksums[migration.version] = migration.checksum
            applied.append(migration)
        return applied

    def status(self, migrations: Iterable[Migration], *,
               expected_version: int | None = None) -> dict[str, Any]:
        """Inspect applied/pending migrations and PRAGMA user_version."""
        ordered = self._validated(migrations)
        rows = self.connection.execute(
            "SELECT version, name, applied_at, checksum FROM schema_migrations "
            "ORDER BY version").fetchall()
        by_version = {item.version: item for item in ordered}
        applied = []
        mismatches: list[int] = []
        for row in rows:
            version = int(row[0])
            stored = row[3]
            expected = by_version.get(version)
            mismatch = (expected is not None and stored is not None
                         and str(stored) and str(stored) != expected.checksum)
            if mismatch:
                mismatches.append(version)
            applied.append({
                "version": version, "name": str(row[1]),
                "applied_at": str(row[2]),
                "checksum": str(stored or ""),
                "checksum_mismatch": bool(mismatch)})
        applied_versions = [item["version"] for item in applied]
        pending = [item.version for item in ordered
                   if item.version not in set(applied_versions)]
        current = int(self.connection.execute(
            "PRAGMA user_version").fetchone()[0])
        return {
            "applied": applied,
            "applied_versions": applied_versions,
            "pending": pending,
            "checksum_mismatches": mismatches,
            "current_schema_version": current,
            "expected_schema_version": expected_version,
            "up_to_date": not pending and not mismatches and (
                expected_version is None or current >= expected_version),
        }


def migration_status(path: str | Path, migrations: Iterable[Migration], *,
                     expected_version: int | None = None) -> dict[str, Any]:
    """Read-only migration status for a SQLite database path.

    A nonexistent path reports all migrations pending and is not created.
    """
    ordered = MigrationRunner._validated(migrations)
    db_path = Path(path)
    mismatches: list[int] = []
    if not db_path.exists():
        applied: list[dict[str, Any]] = []
        current = 0
    else:
        connection = sqlite3.connect(
            f"file:{db_path.resolve()}?mode=ro", uri=True)
        try:
            has_table = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='schema_migrations'").fetchone() is not None
            if has_table:
                columns = {str(row[1]) for row in connection.execute(
                    "PRAGMA table_info(schema_migrations)").fetchall()}
                checksum_expr = "checksum" if "checksum" in columns else "NULL"
                rows = connection.execute(
                    "SELECT version, name, applied_at, " + checksum_expr
                    + " FROM schema_migrations ORDER BY version").fetchall()
                applied = []
                mismatches: list[int] = []
                by_version = {item.version: item for item in ordered}
                for row in rows:
                    version = int(row[0])
                    stored = row[3]
                    expected = by_version.get(version)
                    mismatch = (expected is not None and stored is not None
                                 and str(stored)
                                 and str(stored) != expected.checksum)
                    if mismatch:
                        mismatches.append(version)
                    applied.append({
                        "version": version, "name": str(row[1]),
                        "applied_at": str(row[2]),
                        "checksum": str(stored or ""),
                        "checksum_mismatch": bool(mismatch)})
            else:
                applied = []
                mismatches = []
            current = int(connection.execute(
                "PRAGMA user_version").fetchone()[0])
        finally:
            connection.close()
    applied_versions = [item["version"] for item in applied]
    pending = [item.version for item in ordered
               if item.version not in set(applied_versions)]
    return {
        "applied": applied,
        "applied_versions": applied_versions,
        "pending": pending,
        "checksum_mismatches": mismatches,
        "current_schema_version": current,
        "expected_schema_version": expected_version,
        "up_to_date": not pending and not mismatches and (
            expected_version is None or current >= expected_version),
    }
