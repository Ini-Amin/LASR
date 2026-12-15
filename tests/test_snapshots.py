from lasr.graph import EvidenceGraph, SurfaceGraph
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


def test_snapshot_cannot_restore_nodes_into_another_graph(tmp_path):
    import pytest

    store = EventStore(tmp_path / "snapshot-collision.db")
    surface = SurfaceGraph(store)
    evidence = EvidenceGraph(store)
    surface.upsert_node("shared-id", "host", "localhost")
    state = {"graph_kind": "evidence", "nodes": [{
        "node_id": "shared-id", "node_type": "finding", "label": "bad",
        "attributes_json": "{}", "source_revision": None, "stale": 0,
        "updated_at": "2026-12-15T00:00:00+00:00", "graph_kind": "evidence"}], "edges": []}
    with pytest.raises(ValueError, match="already belongs"):
        evidence.load_state(state)
    store.close()
