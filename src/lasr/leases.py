"""SQLite-backed mutation leases with TTL and fencing tokens.

A lease grants one owner the right to mutate a named resource (for example a
workspace file) until it expires. Other owners get LeaseConflict until the
lease is released or expires. This is cooperative concurrency control, not
an OS lock or a security boundary.
"""
from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any


class LeaseConflict(RuntimeError):
    def __init__(self, resource: str, owner: str, expires_at: float):
        super().__init__(f"resource {resource!r} is leased by {owner!r} until {expires_at:.3f}")
        self.resource = resource
        self.owner = owner
        self.expires_at = expires_at


class MutationLeaseManager:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS mutation_leases (
                    resource TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    token TEXT NOT NULL,
                    acquired_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                )
            """)

    @staticmethod
    def _validate(resource: str, owner: str, ttl_seconds: float) -> None:
        if not str(resource).strip():
            raise ValueError("resource is required")
        if not str(owner).strip():
            raise ValueError("owner is required")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        return {"resource": row["resource"], "owner": row["owner"],
                "token": row["token"], "acquired_at": row["acquired_at"],
                "expires_at": row["expires_at"]}

    def acquire(self, resource: str, owner: str, ttl_seconds: float = 60.0,
                *, now: float | None = None) -> dict[str, Any]:
        self._validate(resource, owner, ttl_seconds)
        current = time.time() if now is None else float(now)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mutation_leases WHERE resource=?", (resource,)).fetchone()
            if row is not None and row["expires_at"] > current \
                    and row["owner"] != owner:
                raise LeaseConflict(resource, row["owner"], row["expires_at"])
            token = uuid.uuid4().hex
            expires = current + float(ttl_seconds)
            conn.execute(
                "INSERT INTO mutation_leases(resource, owner, token, acquired_at, expires_at) "
                "VALUES(?,?,?,?,?) ON CONFLICT(resource) DO UPDATE SET "
                "owner=excluded.owner, token=excluded.token, "
                "acquired_at=excluded.acquired_at, expires_at=excluded.expires_at",
                (resource, owner, token, current, expires))
            return {"resource": resource, "owner": owner, "token": token,
                    "acquired_at": current, "expires_at": expires}

    def renew(self, resource: str, token: str, ttl_seconds: float = 60.0,
              *, now: float | None = None) -> dict[str, Any]:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        current = time.time() if now is None else float(now)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mutation_leases WHERE resource=?", (resource,)).fetchone()
            if row is None or row["token"] != token:
                raise LeaseConflict(resource, row["owner"] if row else "", 
                                    row["expires_at"] if row else 0.0)
            if row["expires_at"] <= current:
                raise LeaseConflict(resource, row["owner"], row["expires_at"])
            expires = current + float(ttl_seconds)
            conn.execute(
                "UPDATE mutation_leases SET expires_at=? WHERE resource=? AND token=?",
                (expires, resource, token))
            return {"resource": resource, "owner": row["owner"], "token": token,
                    "acquired_at": row["acquired_at"], "expires_at": expires}

    def release(self, resource: str, token: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM mutation_leases WHERE resource=? AND token=?",
                (resource, token))
            return cursor.rowcount > 0

    def get(self, resource: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mutation_leases WHERE resource=?", (resource,)).fetchone()
        return self._row(row) if row is not None else None

    def active(self, *, now: float | None = None) -> list[dict[str, Any]]:
        current = time.time() if now is None else float(now)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM mutation_leases WHERE expires_at > ? ORDER BY resource",
                (current,)).fetchall()
        return [self._row(row) for row in rows]

    def purge_expired(self, *, now: float | None = None) -> int:
        current = time.time() if now is None else float(now)
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM mutation_leases WHERE expires_at <= ?", (current,))
            return cursor.rowcount
