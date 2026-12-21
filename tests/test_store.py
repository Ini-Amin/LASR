from lasr.store import EventStore


def test_evidence_provenance_is_recorded_and_schema_versioned(tmp_path):
    store = EventStore(tmp_path / "provenance.db")
    assert store._db.execute("PRAGMA user_version").fetchone()[0] == 4
    digest = store.put_evidence(
        b"HTTP/1.1 200 OK", "text/plain", run_id="run-1",
        tool="http_request", tool_call_id="call-7")
    assert store.evidence_provenance(digest) == [{
        "run_id": "run-1", "tool": "http_request",
        "tool_call_id": "call-7"}]
    store.close()


def test_legacy_store_is_migrated_with_evidence_provenance_table(tmp_path):
    import sqlite3

    path = tmp_path / "legacy.db"
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE, event_type TEXT NOT NULL,
            created_at TEXT NOT NULL, payload_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE);
        CREATE TABLE evidence_blobs (sha256 TEXT PRIMARY KEY,
            media_type TEXT NOT NULL, byte_length INTEGER NOT NULL,
            content BLOB NOT NULL, created_at TEXT NOT NULL);
    """)
    db.commit()
    db.close()
    store = EventStore(path)
    assert store._db.execute("PRAGMA user_version").fetchone()[0] == 4
    columns = [row["name"] for row in
               store._db.execute("PRAGMA table_info(evidence_provenance)")]
    assert columns == ["id", "sha256", "run_id", "tool", "tool_call_id",
                       "created_at"]
    digest = store.put_evidence(b"legacy upgrade", "text/plain",
                                run_id="r1", tool="http_request",
                                tool_call_id="c1")
    assert store.evidence_provenance(digest)[0]["tool"] == "http_request"
    store.close()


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


def test_legacy_graph_schema_is_migrated_before_kind_indexes(tmp_path):
    import sqlite3

    path = tmp_path / "legacy.db"
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
            event_type TEXT NOT NULL, created_at TEXT NOT NULL, payload_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE);
        CREATE TABLE evidence_blobs (sha256 TEXT PRIMARY KEY, media_type TEXT NOT NULL,
            byte_length INTEGER NOT NULL, content BLOB NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE graph_nodes (node_id TEXT PRIMARY KEY, node_type TEXT NOT NULL, label TEXT NOT NULL,
            attributes_json TEXT NOT NULL, source_revision TEXT, stale INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL);
        CREATE TABLE graph_edges (source_id TEXT NOT NULL, target_id TEXT NOT NULL, relation TEXT NOT NULL,
            attributes_json TEXT NOT NULL, PRIMARY KEY(source_id,target_id,relation),
            FOREIGN KEY(source_id) REFERENCES graph_nodes(node_id),
            FOREIGN KEY(target_id) REFERENCES graph_nodes(node_id));
    """)
    db.commit()
    db.close()
    store = EventStore(path)
    node_columns = {row["name"] for row in store._db.execute("PRAGMA table_info(graph_nodes)")}
    edge_columns = {row["name"] for row in store._db.execute("PRAGMA table_info(graph_edges)")}
    assert "graph_kind" in node_columns
    assert "graph_kind" in edge_columns
    store.close()

class _TrackingLock:
    def __init__(self):
        import threading
        self._inner = threading.RLock()
        self.depth = 0
        self.acquires = 0

    def __enter__(self):
        self._inner.acquire()
        self.depth += 1
        self.acquires += 1
        return self

    def __exit__(self, exc_type, exc, tb):
        self.depth -= 1
        self._inner.release()
        return False

class _LockedDB:
    def __init__(self, inner, lock):
        self._inner = inner
        self._lock = lock

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def execute(self, *args, **kwargs):
        if self._lock.depth <= 0:
            raise AssertionError("sqlite execute outside store lock")
        return self._inner.execute(*args, **kwargs)


def test_store_read_queries_hold_lock_and_public_event_api(tmp_path):
    from lasr.gate import HostRegistry
    from lasr.knowledge import knowledge_utilization
    from lasr.ttda import TTDAEngine

    store = EventStore(tmp_path / "lasr.db")
    try:
        store.append("trust.assessment.created", {"engagement_id": "e",
                                                  "target_id": "t"})
        store.append("scope.host_discovered", {"host": "a.example"})
        lock = _TrackingLock()
        store._lock = lock
        store._db = _LockedDB(store._db, lock)

        assert store.get_event(1) is not None
        assert store.latest_event_position()[0] == 2
        assert store.verify_chain()[0] is True
        registry = HostRegistry(store)
        assert "a.example" in registry.discovered_hosts()
        engine = TTDAEngine(store)
        assert engine._iter_events("scope.host_discovered")
        util = knowledge_utilization(store)
        assert isinstance(util, dict)
    finally:
        store.close()
