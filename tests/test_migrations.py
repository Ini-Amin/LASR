"""Versioned SQLite migrations for LASR stores."""
from __future__ import annotations

import sqlite3

import pytest

from lasr.migrations import Migration, MigrationError, MigrationRunner
from lasr.store import EventStore


def test_runner_applies_pending_once_in_version_order(tmp_path):
    connection = sqlite3.connect(tmp_path / "m.db")
    try:
        runner = MigrationRunner(connection)
        migrations = [
            Migration(2, "seed", "INSERT INTO items(value) VALUES ('ok');"),
            Migration(1, "base", "CREATE TABLE items (value TEXT NOT NULL);"),
        ]
        assert [item.version for item in runner.pending(migrations)] == [1, 2]
        applied = runner.apply(migrations)
        assert [item.version for item in applied] == [1, 2]
        assert runner.applied_versions() == [1, 2]
        assert runner.pending(migrations) == []
        assert runner.apply(migrations) == []
        assert connection.execute("SELECT value FROM items").fetchone()[0] == "ok"
        # Applying new migrations later only runs the new one.
        later = Migration(3, "extra", "CREATE TABLE extra (x INTEGER);")
        assert [item.version for item in runner.apply([*migrations, later])] == [3]
        assert runner.applied_versions() == [1, 2, 3]
    finally:
        connection.close()


def test_runner_rejects_duplicate_versions_and_rolls_back_failed_script(tmp_path):
    connection = sqlite3.connect(tmp_path / "m.db")
    try:
        runner = MigrationRunner(connection)
        with pytest.raises(MigrationError, match="duplicate"):
            runner.apply([
                Migration(1, "one", "CREATE TABLE a (x INTEGER);"),
                Migration(1, "dup", "CREATE TABLE b (x INTEGER);"),
            ])
        good = Migration(1, "good", "CREATE TABLE a (x INTEGER);")
        bad = Migration(2, "bad", "INSERT INTO missing_table VALUES (1);")
        with pytest.raises(MigrationError, match="bad"):
            runner.apply([good, bad])
        assert runner.applied_versions() == [1]
        assert [item.version for item in runner.pending([good, bad])] == [2]
    finally:
        connection.close()


def test_event_store_uses_versioned_migrations_idempotently(tmp_path):
    db_path = tmp_path / "lasr.db"
    store = EventStore(db_path)
    try:
        versions = [row[0] for row in store._db.execute(
            "SELECT version FROM schema_migrations ORDER BY version")]
        assert versions == [1, 2]
        assert store._db.execute("PRAGMA user_version").fetchone()[0] == 3
    finally:
        store.close()
    reopened = EventStore(db_path)
    try:
        versions = [row[0] for row in reopened._db.execute(
            "SELECT version FROM schema_migrations ORDER BY version")]
        assert versions == [1, 2]
    finally:
        reopened.close()
