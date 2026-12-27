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
        assert versions == [1, 2, 3, 4]
        assert store._db.execute("PRAGMA user_version").fetchone()[0] == 5
    finally:
        store.close()
    reopened = EventStore(db_path)
    try:
        versions = [row[0] for row in reopened._db.execute(
            "SELECT version FROM schema_migrations ORDER BY version")]
        assert versions == [1, 2, 3, 4]
    finally:
        reopened.close()


def test_migration_status_reports_applied_pending_and_schema(tmp_path):
    from lasr.migrations import migration_status
    from lasr.store import SCHEMA_VERSION, STORE_MIGRATIONS

    missing = tmp_path / "missing.db"
    pending = migration_status(missing, STORE_MIGRATIONS,
                               expected_version=SCHEMA_VERSION)
    assert [item["version"] for item in pending["applied"]] == []
    assert pending["pending"] == [m.version for m in STORE_MIGRATIONS]
    assert pending["current_schema_version"] == 0
    assert pending["expected_schema_version"] == SCHEMA_VERSION
    assert pending["up_to_date"] is False
    assert not missing.exists()

    db_path = tmp_path / "ready.db"
    store = EventStore(db_path)
    store.close()
    ready = migration_status(db_path, STORE_MIGRATIONS,
                             expected_version=SCHEMA_VERSION)
    assert [item["version"] for item in ready["applied"]] == [1, 2, 3, 4]
    assert [item["name"] for item in ready["applied"]] == [
        "base_schema", "evidence_provenance", "event_payload_encryption",
        "store_crypto_meta"]
    assert ready["pending"] == []
    assert ready["current_schema_version"] == SCHEMA_VERSION
    assert ready["expected_schema_version"] == SCHEMA_VERSION
    assert ready["up_to_date"] is True


def test_cli_migrations_status_json_and_human(tmp_path, monkeypatch, capsys):
    import json
    import sys

    from lasr import cli

    db_path = tmp_path / "cli.db"
    monkeypatch.setattr(sys, "argv", [
        "lasr", "migrations", "status", "--db", str(db_path), "--json"])
    cli.main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["pending"] == [1, 2, 3, 4]
    assert payload["current_schema_version"] == 0
    assert payload["up_to_date"] is False
    assert not db_path.exists()

    store = EventStore(db_path)
    store.close()
    monkeypatch.setattr(sys, "argv", [
        "lasr", "migrations", "status", "--db", str(db_path)])
    cli.main()
    out = capsys.readouterr().out
    assert "Applied" in out and "Pending" in out
    assert "up to date" in out.lower()


def test_runner_rejects_changed_migration_checksum(tmp_path):
    from lasr.migrations import migration_status

    connection = sqlite3.connect(tmp_path / "m.db")
    try:
        runner = MigrationRunner(connection)
        migration = Migration(1, "base", "CREATE TABLE items (value TEXT);")
        runner.apply([migration])
        row = connection.execute(
            "SELECT checksum FROM schema_migrations WHERE version=1"
        ).fetchone()
        assert row[0] == migration.checksum
        changed = Migration(
            1, "base", "CREATE TABLE items (value TEXT); -- changed")
        with pytest.raises(MigrationError, match="checksum mismatch"):
            runner.apply([changed])
        status = runner.status([changed])
        assert status["checksum_mismatches"] == [1]
        assert status["applied"][0]["checksum_mismatch"] is True
        assert status["up_to_date"] is False
    finally:
        connection.close()
    disk = migration_status(tmp_path / "m.db", [changed])
    assert disk["checksum_mismatches"] == [1]


def test_runner_adds_checksum_column_to_legacy_table(tmp_path):
    connection = sqlite3.connect(tmp_path / "legacy.db")
    try:
        connection.execute(
            "CREATE TABLE schema_migrations ("
            "version INTEGER PRIMARY KEY, name TEXT NOT NULL, "
            "applied_at TEXT NOT NULL)")
        connection.execute(
            "INSERT INTO schema_migrations VALUES "
            "(1, 'base', '2026-01-01T00:00:00+00:00')")
        connection.commit()
        runner = MigrationRunner(connection)
        columns = [row[1] for row in connection.execute(
            "PRAGMA table_info(schema_migrations)").fetchall()]
        assert "checksum" in columns
        migration = Migration(1, "base", "CREATE TABLE x (y INTEGER);")
        assert runner.apply([migration]) == []
    finally:
        connection.close()
