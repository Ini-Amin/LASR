"""Versioned SQLite schema migrations.

The runner records applied versions in ``schema_migrations`` and executes each
pending migration inside an explicit transaction so a failing script leaves the
database at the last successful version.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable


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


class MigrationRunner:
    def __init__(self, connection: sqlite3.Connection):
        self.connection = connection
        self.connection.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, "
            "name TEXT NOT NULL, "
            "applied_at TEXT NOT NULL)")
        self.connection.commit()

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

    def apply(self, migrations: Iterable[Migration]) -> list[Migration]:
        pending = self.pending(migrations)
        applied: list[Migration] = []
        for migration in pending:
            now = datetime.now(timezone.utc).isoformat()
            escaped_name = migration.name.replace("'", "''")
            script = (
                "BEGIN IMMEDIATE;\n"
                + migration.sql.rstrip()
                + "\nINSERT INTO schema_migrations(version, name, applied_at) "
                + f"VALUES ({int(migration.version)}, '{escaped_name}', '{now}');\n"
                + "COMMIT;")
            try:
                self.connection.executescript(script)
            except sqlite3.Error as exc:
                try:
                    if self.connection.in_transaction:
                        self.connection.rollback()
                except sqlite3.Error:
                    pass
                raise MigrationError(
                    f"migration {migration.version} ({migration.name}) failed: {exc}"
                ) from exc
            applied.append(migration)
        return applied
