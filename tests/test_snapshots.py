from lasr.graph import SurfaceGraph
from lasr.snapshots import SnapshotManager
from lasr.store import EventStore


def test_graph_snapshot_restore_replays_events_after_checkpoint(tmp_path):
    store = EventStore(tmp_path / "snap.db")
    graph = SurfaceGraph(store)
    graph.upsert_node("host:one", "host", "localhost")
    graph.upsert_node("route:one", "route", "/")
    graph.add_edge("host:one", "route:one", "serves")
    manager = SnapshotManager(store)
    snapshot_id = manager.create_graph_snapshot(graph)
    assert manager.verify(snapshot_id)
    graph.upsert_node("endpoint:two", "endpoint", "/health")
    assert graph.get_node("endpoint:two") is not None
    replayed = manager.restore_graph(graph, snapshot_id)
    assert replayed >= 1
    assert graph.get_node("endpoint:two") is not None
    assert graph.get_node("host:one") is not None
    store.close()


def test_snapshot_detects_payload_tampering(tmp_path):
    import pytest
    from lasr.snapshots import SnapshotVerificationError

    store = EventStore(tmp_path / "tamper.db")
    store.append("state.changed", {"value": 1})
    manager = SnapshotManager(store)
    snapshot_id = manager.create("test", {"state": {"value": 1}})
    with store._db:
        store._db.execute("DROP TRIGGER snapshots_no_update")
        store._db.execute("UPDATE state_snapshots SET payload_json='{}' WHERE snapshot_id=?", (snapshot_id,))
    assert not manager.verify(snapshot_id)
    with pytest.raises(SnapshotVerificationError):
        manager.load(snapshot_id)
    store.close()
