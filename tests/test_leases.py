"""Hermetic tests for SQLite mutation leases and write_file integration."""
from __future__ import annotations

import multiprocessing
from pathlib import Path

import pytest

from lasr.leases import LeaseConflict, MutationLeaseManager
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


def _race_acquire(db_path: str, resource: str, owner: str, barrier, queue) -> None:
    manager = MutationLeaseManager(db_path)
    barrier.wait()
    try:
        lease = manager.acquire(resource, owner, 10.0, now=100.0)
        queue.put(("ok", lease["token"]))
    except LeaseConflict as exc:
        queue.put(("conflict", exc.owner))


def test_lease_acquire_conflict_release_and_expiry(tmp_path):
    manager = MutationLeaseManager(tmp_path / "leases.db")
    lease = manager.acquire("app.py", "worker-0", 10.0, now=100.0)
    assert lease["owner"] == "worker-0"
    assert manager.get("app.py")["token"] == lease["token"]
    with pytest.raises(LeaseConflict) as conflict:
        manager.acquire("app.py", "worker-1", 10.0, now=101.0)
    assert conflict.value.owner == "worker-0"
    # Same owner may re-acquire and gets a fresh fencing token.
    renewed = manager.acquire("app.py", "worker-0", 10.0, now=101.0)
    assert renewed["token"] != lease["token"]
    assert manager.release("app.py", lease["token"]) is False
    assert manager.release("app.py", renewed["token"]) is True
    assert manager.active(now=102.0) == []
    # Expired lease can be taken by another owner.
    manager.acquire("app.py", "worker-0", 5.0, now=100.0)
    taken = manager.acquire("app.py", "worker-1", 5.0, now=106.0)
    assert taken["owner"] == "worker-1"
    assert manager.purge_expired(now=200.0) == 1


def test_lease_renew_requires_matching_token(tmp_path):
    manager = MutationLeaseManager(tmp_path / "leases.db")
    lease = manager.acquire("app.py", "worker-0", 5.0, now=100.0)
    renewed = manager.renew("app.py", lease["token"], 5.0, now=104.0)
    assert renewed["expires_at"] == 109.0
    with pytest.raises(LeaseConflict):
        manager.renew("app.py", "wrong-token", 5.0, now=104.0)
    with pytest.raises(LeaseConflict):
        manager.renew("app.py", lease["token"], 5.0, now=110.0)


def test_write_file_honors_mutation_lease(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    leases = MutationLeaseManager(tmp_path / "leases.db")
    tools = ToolExecutor(store=store, run_id="run", workspace=tmp_path / "ws",
                         scope=HuntScope.build("http://127.0.0.1:9"),
                         lease_manager=leases)
    held = leases.acquire("notes.txt", "worker-1", 30.0)
    blocked = tools.execute("write_file", {"path": "notes.txt", "content": "x"},
                            {"role": "worker", "worker_id": "worker-0"})
    assert blocked["error"] == "lease_conflict"
    assert blocked["holder"] == "worker-1"
    assert not (tmp_path / "ws" / "notes.txt").exists()
    leases.release("notes.txt", held["token"])
    written = tools.execute("write_file", {"path": "notes.txt", "content": "x"},
                            {"role": "worker", "worker_id": "worker-0"})
    assert written["path"] == "notes.txt"
    assert (tmp_path / "ws" / "notes.txt").read_text(encoding="utf-8") == "x"
    assert leases.active() == []
    events = [e.event_type for e in store.list_events(limit=100)]
    assert "hunt.lease_conflict" in events
    store.close()


def test_lease_acquire_is_atomic_across_processes(tmp_path):
    db_path = str(tmp_path / "leases.db")
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(4)
    queue = ctx.Queue()
    procs = [ctx.Process(target=_race_acquire,
                         args=(db_path, "shared.txt", f"racer-{index}",
                               barrier, queue))
             for index in range(4)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=10)
        assert proc.exitcode == 0
    outcomes = [queue.get(timeout=2) for _ in procs]
    assert sum(1 for kind, _ in outcomes if kind == "ok") == 1
    assert sum(1 for kind, _ in outcomes if kind == "conflict") == 3


def test_lease_advisory_lock_file_survives_release_and_stale_file(tmp_path):
    manager = MutationLeaseManager(tmp_path / "leases.db")
    lease = manager.acquire("app.py", "worker-0", 10.0, now=100.0)
    lock_dir = Path(str(tmp_path / "leases.db") + ".locks")
    lock_files = list(lock_dir.glob("*.lock"))
    assert len(lock_files) == 1
    # A stale lock file left by a dead process must not block a new owner.
    lock_files[0].write_text("stale", encoding="utf-8")
    assert manager.release("app.py", lease["token"]) is True
    assert lock_files[0].exists()
    taken = manager.acquire("app.py", "worker-1", 10.0, now=101.0)
    assert taken["owner"] == "worker-1"


def test_lease_acquire_purges_expired_rows(tmp_path):
    manager = MutationLeaseManager(tmp_path / "leases.db")
    manager.acquire("old.txt", "worker-0", 5.0, now=100.0)
    manager.acquire("app.py", "worker-1", 10.0, now=106.0)
    assert manager.get("old.txt") is None
    assert manager.get("app.py")["owner"] == "worker-1"
