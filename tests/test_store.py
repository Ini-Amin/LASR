from lasr.store import EventStore


def test_event_chain_and_evidence_dedup(tmp_path):
    store = EventStore(tmp_path / "test.db")
    first = store.append("run.created", {"run": "r1"})
    second = store.append("finding.candidate", {"finding": "f1"})
    assert first.seq == 1
    assert second.previous_hash == first.event_hash
    assert store.verify_chain() == (True, None)
    a = store.put_evidence(b"same evidence", "text/plain")
    b = store.put_evidence(b"same evidence", "text/plain")
    assert a == b
    assert store.get_evidence(a) == b"same evidence"
    store.close()


def test_event_and_evidence_are_immutable(tmp_path):
    import sqlite3
    store = EventStore(tmp_path / "immutable.db")
    event = store.append("run.created", {"run": "r1"})
    digest = store.put_evidence(b"immutable")
    try:
        with store._db:
            store._db.execute("UPDATE events SET event_type='tampered' WHERE seq=?", (event.seq,))
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("event update should be rejected")
    try:
        with store._db:
            store._db.execute("DELETE FROM evidence_blobs WHERE sha256=?", (digest,))
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("evidence deletion should be rejected")
    assert store.verify_chain() == (True, None)
    store.close()
