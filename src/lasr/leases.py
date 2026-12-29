"""SQLite-backed mutation leases with TTL and fencing tokens.

A lease grants one owner the right to mutate a named resource (for example a
workspace file) until it expires. Other owners get LeaseConflict until the
lease is released or expires. This is cooperative concurrency control, not
a security boundary.

Cross-process correctness has two layers:

* a per-resource OS advisory lock (``flock`` on POSIX) that is released by
  the kernel when a process dies, so a stale lock file never blocks a new
  owner and the lock inode is never unlinked while held;
* a SQLite ``BEGIN IMMEDIATE`` transaction that makes the check-and-upsert
  atomic and keeps the durable TTL plus fencing token.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterator

_TOKEN_HASH_PREFIX = "sha256:"


def _hash_token(token: str) -> str:
    return _TOKEN_HASH_PREFIX + hashlib.sha256(
        token.encode("utf-8")).hexdigest()


def _token_matches(stored: str, presented: str) -> bool:
    if not isinstance(stored, str) or not isinstance(presented, str):
        return False
    if not stored or not presented:
        return False
    if stored.startswith(_TOKEN_HASH_PREFIX):
        return hmac.compare_digest(stored, _hash_token(presented))
    return hmac.compare_digest(stored, presented)

try:  # POSIX advisory locks; Windows falls back to the in-process lock.
    import fcntl
except ImportError:  # pragma: no cover - exercised on non-POSIX hosts
    fcntl = None  # type: ignore[assignment]

class LeaseConflict(RuntimeError):
    def __init__(self, resource: str, owner: str, expires_at: float):
        super().__init__(f"resource {resource!r} is leased by {owner!r} until {expires_at:.3f}")
        self.resource = resource
        self.owner = owner
        self.expires_at = expires_at

class MutationLeaseManager:
    # Process-wide per-(lock_dir, resource) ownership registry for
    # _advisory_lock. Keyed by resolved lock directory so independent
    # SQLite stores in the same process never serialize on each other,
    # and reference-counted so idle entries are pruned automatically.
    _local_locks: dict[tuple[str, str], dict[str, Any]] = {}
    _local_locks_guard = threading.Lock()

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._lock_dir = Path(str(self.path) + ".locks")
        self._lock_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            self._lock_dir.chmod(0o700)
        self._init_schema()

    def _connect(self, *, configure_wal: bool = False) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        if configure_wal:
            # WAL keeps readers (dashboards, other workers) from blocking the
            # lease write path and survives crashes without a rollback journal.
            # Switching journal mode needs a brief exclusive lock and does not
            # honor busy_timeout, so concurrent first-time openers can collide
            # here. The mode persists in the database file once set, so retry a
            # few times and otherwise carry on with the default journal.
            self._enable_wal(conn)
        return conn

    @staticmethod
    def _enable_wal(conn: sqlite3.Connection) -> None:
        for attempt in range(5):
            try:
                mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            except sqlite3.OperationalError:
                mode = None
            if str(mode).lower() == "wal":
                return
            time.sleep(0.05 * (attempt + 1))

    def _init_schema(self) -> None:
        conn = self._connect(configure_wal=True)
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS mutation_leases (
                    resource TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    token TEXT NOT NULL,
                    acquired_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                )
            """)
            # Monotonic fence survives release/expiry so a stale holder can
            # never resurrect an old token after another owner took over.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS lease_fence (
                    key TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                )
            """)
        finally:
            conn.close()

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

    @contextlib.contextmanager
    def _advisory_lock(self, resource: str) -> Iterator[None]:
        """Serialize local processes for one resource without unlinking inode.

        Reentrant within a single thread: nested acquisition (e.g.
        ``resource_lock`` wrapping a ``_transaction``/``renew`` for the
        same resource) increments the depth instead of flock()-ing a
        second fd, which would self-deadlock against the first.
        """
        digest = hashlib.sha256(str(resource).encode("utf-8")).hexdigest()[:32]
        lock_key = (str(self._lock_dir.resolve()), digest)
        ident = threading.get_ident()
        with MutationLeaseManager._local_locks_guard:
            entry = MutationLeaseManager._local_locks.get(lock_key)
            if entry is None:
                entry = {"owner": None, "depth": 0, "refs": 0, "fd": None,
                         "cond": threading.Condition()}
                MutationLeaseManager._local_locks[lock_key] = entry
            entry["refs"] += 1
        cond = entry["cond"]
        reentrant = False
        acquired_outer = False
        fd: int | None = None
        try:
            with cond:
                while entry["owner"] is not None and entry["owner"] != ident:
                    cond.wait()
                if entry["owner"] == ident:
                    entry["depth"] += 1
                    reentrant = True
                else:
                    entry["owner"] = ident
                    entry["depth"] = 1
                    acquired_outer = True
            if reentrant:
                yield
                return
            if fcntl is not None:
                lock_path = self._lock_dir / f"{digest}.lock"
                fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            with cond:
                entry["fd"] = fd
            yield
        finally:
            if reentrant:
                with cond:
                    entry["depth"] -= 1
                    if entry["depth"] <= 0:
                        entry["owner"] = None
                        cond.notify_all()
            elif acquired_outer:
                # Release kernel flock BEFORE waking waiters so the next
                # thread never observes a still-held lock descriptor.
                if fd is not None:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    with contextlib.suppress(OSError):
                        os.close(fd)
                with cond:
                    entry["depth"] = 0
                    entry["owner"] = None
                    entry["fd"] = None
                    cond.notify_all()
            with MutationLeaseManager._local_locks_guard:
                entry["refs"] -= 1
                if (entry["refs"] <= 0
                        and entry["owner"] is None
                        and MutationLeaseManager._local_locks.get(lock_key) is entry):
                    del MutationLeaseManager._local_locks[lock_key]

    @contextlib.contextmanager
    def resource_lock(self, resource: str) -> Iterator[None]:
        """Serialize cross-process work on one resource without touching its lease."""
        with self._advisory_lock(resource):
            yield

    @contextlib.contextmanager
    def _transaction(self, resource: str | None = None) -> Iterator[sqlite3.Connection]:
        lock = self._advisory_lock(resource) if resource is not None else self._lock
        with lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def acquire(self, resource: str, owner: str, ttl_seconds: float = 60.0,
                *, now: float | None = None) -> dict[str, Any]:
        self._validate(resource, owner, ttl_seconds)
        current = time.time() if now is None else float(now)
        with self._transaction(resource) as conn:
            conn.execute("DELETE FROM mutation_leases WHERE expires_at <= ?",
                         (current,))
            row = conn.execute(
                "SELECT * FROM mutation_leases WHERE resource=?", (resource,)).fetchone()
            if row is not None and row["expires_at"] > current \
                    and row["owner"] != owner:
                raise LeaseConflict(resource, row["owner"], row["expires_at"])
            conn.execute(
                "INSERT INTO lease_fence(key, value) VALUES('fence', 1) "
                "ON CONFLICT(key) DO UPDATE SET value=value+1")
            fence = conn.execute(
                "SELECT value FROM lease_fence WHERE key='fence'").fetchone()[0]
            # Monotonic prefix plus a random suffix: ordered fencing token
            # that is still unique across processes. Stored hashed at rest;
            # plaintext is returned once to the caller.
            token = f"{int(fence):012d}-{uuid.uuid4().hex}"
            stored_token = _hash_token(token)
            expires = current + float(ttl_seconds)
            conn.execute(
                "INSERT INTO mutation_leases(resource, owner, token, acquired_at, expires_at) "
                "VALUES(?,?,?,?,?) ON CONFLICT(resource) DO UPDATE SET "
                "owner=excluded.owner, token=excluded.token, "
                "acquired_at=excluded.acquired_at, expires_at=excluded.expires_at",
                (resource, owner, stored_token, current, expires))
            return {"resource": resource, "owner": owner, "token": token,
                    "acquired_at": current, "expires_at": expires}

    def renew(self, resource: str, token: str, ttl_seconds: float = 60.0,
              *, now: float | None = None) -> dict[str, Any]:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        current = time.time() if now is None else float(now)
        with self._transaction(resource) as conn:
            row = conn.execute(
                "SELECT * FROM mutation_leases WHERE resource=?", (resource,)).fetchone()
            if row is None or not _token_matches(str(row["token"]), token):
                raise LeaseConflict(resource, row["owner"] if row else "",
                                    row["expires_at"] if row else 0.0)
            if row["expires_at"] <= current:
                raise LeaseConflict(resource, row["owner"], row["expires_at"])
            expires = current + float(ttl_seconds)
            conn.execute(
                "UPDATE mutation_leases SET expires_at=? WHERE resource=? AND token=?",
                (expires, resource, row["token"]))
            return {"resource": resource, "owner": row["owner"], "token": token,
                    "acquired_at": row["acquired_at"], "expires_at": expires}

    def assert_held(self, resource: str, token: str,
                    *, now: float | None = None) -> dict[str, Any]:
        """Fencing check immediately before a mutation.

        Raises LeaseConflict when the lease expired or another owner acquired
        it, so a writer cannot clobber a resource after losing its lease.
        """
        current = time.time() if now is None else float(now)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM mutation_leases WHERE resource=?",
                (resource,)).fetchone()
        finally:
            conn.close()
        if row is None or not _token_matches(str(row["token"]), token):
            raise LeaseConflict(resource, row["owner"] if row else "",
                                row["expires_at"] if row else 0.0)
        if row["expires_at"] <= current:
            raise LeaseConflict(resource, row["owner"], row["expires_at"])
        return self._row(row)

    def release(self, resource: str, token: str) -> bool:
        with self._transaction(resource) as conn:
            row = conn.execute(
                "SELECT token FROM mutation_leases WHERE resource=?",
                (resource,)).fetchone()
            if row is None or not _token_matches(str(row["token"]), token):
                return False
            cursor = conn.execute(
                "DELETE FROM mutation_leases WHERE resource=? AND token=?",
                (resource, row["token"]))
            return cursor.rowcount > 0

    def matches_token(self, resource: str, token: str) -> bool:
        """Constant-time check whether token matches the stored lease row."""
        if not isinstance(token, str) or not token:
            return False
        row = self.get(resource)
        if row is None:
            return False
        return _token_matches(str(row["token"]), token)

    def force_release(self, resource: str) -> bool:
        """Coordinator force-release: bump fence and delete any lease row."""
        if not str(resource).strip():
            raise ValueError("resource is required")
        with self._transaction(resource) as conn:
            conn.execute(
                "INSERT INTO lease_fence(key, value) VALUES('fence', 1) "
                "ON CONFLICT(key) DO UPDATE SET value=value+1")
            cursor = conn.execute(
                "DELETE FROM mutation_leases WHERE resource=?", (resource,))
            return cursor.rowcount > 0

    def get(self, resource: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM mutation_leases WHERE resource=?", (resource,)).fetchone()
        finally:
            conn.close()
        return self._row(row) if row is not None else None

    def active(self, *, now: float | None = None) -> list[dict[str, Any]]:
        current = time.time() if now is None else float(now)
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM mutation_leases WHERE expires_at > ? ORDER BY resource",
                (current,)).fetchall()
        finally:
            conn.close()
        return [self._row(row) for row in rows]

    def purge_expired(self, *, now: float | None = None) -> int:
        current = time.time() if now is None else float(now)
        with self._transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM mutation_leases WHERE expires_at <= ?", (current,))
            return cursor.rowcount
