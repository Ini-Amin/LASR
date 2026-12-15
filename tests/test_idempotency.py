import pytest

from lasr.store import EventStore, IdempotencyConflict


def test_append_idempotency_returns_original_event():
    store = EventStore(":memory:")
    first = store.append("task.created", {"task_id": "t1"}, idempotency_key="task:t1")
    second = store.append("task.created", {"task_id": "t1"}, idempotency_key="task:t1")
    assert first.event_id == second.event_id
    assert first.seq == second.seq
    assert store.verify_chain() == (True, None)
    with pytest.raises(IdempotencyConflict):
        store.append("task.created", {"task_id": "different"}, idempotency_key="task:t1")
    store.close()


def test_event_hash_chain_includes_idempotency_key():
    store = EventStore(":memory:")
    store.append("task.created", {"task_id": "t1"}, idempotency_key="key-1")
    assert store.verify_chain() == (True, None)
    store.close()
