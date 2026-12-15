import pytest

from lasr.graph import CoverageGraph, EvidenceGraph, GraphProjection, SurfaceGraph
from lasr.store import EventStore


def test_typed_graphs_are_isolated_and_enforce_node_types(tmp_path):
    store = EventStore(tmp_path / "typed.db")
    surface = SurfaceGraph(store)
    evidence = EvidenceGraph(store)
    coverage = CoverageGraph(store)
    surface.upsert_node("asset:api", "endpoint", "/api/profile")
    evidence.upsert_node("finding:1", "finding", "candidate finding")
    coverage.upsert_node("coverage:1", "coverage", "endpoint coverage")
    assert surface.get_node("finding:1") is None
    assert evidence.get_node("asset:api") is None
    assert coverage.get_node("asset:api") is None
    with pytest.raises(ValueError, match="not valid"):
        surface.upsert_node("bad", "finding", "wrong graph")
    with pytest.raises(ValueError, match="already belongs"):
        evidence.upsert_node("asset:api", "finding", "colliding id")
    store.close()


def test_projection_replay_is_idempotent_and_checkpointed(tmp_path):
    store = EventStore(tmp_path / "projection.db")
    graph = SurfaceGraph(store)
    graph.upsert_node("host:one", "host", "localhost")
    graph.upsert_node("endpoint:one", "endpoint", "/health")
    graph.add_edge("host:one", "endpoint:one", "exposes")
    assert graph.project_pending(batch_size=1) >= 3
    first = graph.list_nodes()
    assert graph.project_pending(batch_size=1) == 0
    assert graph.list_nodes() == first
    graph.rebuild(batch_size=1)
    assert graph.list_nodes() == first
    assert graph.neighborhood("host:one", depth=1)[1].node_id == "endpoint:one"
    store.close()


def test_delete_node_removes_incident_edges(tmp_path):
    store = EventStore(tmp_path / "delete.db")
    graph = SurfaceGraph(store)
    graph.upsert_node("host", "host", "localhost")
    graph.upsert_node("route", "route", "/")
    graph.add_edge("host", "route", "serves")
    assert graph.delete_node("route")
    assert graph.get_node("route") is None
    assert graph.neighborhood("host", depth=2) == [graph.get_node("host")]
    store.close()


def test_generic_projection_keeps_legacy_default_graph(tmp_path):
    store = EventStore(tmp_path / "generic.db")
    graph = GraphProjection(store)
    graph.upsert_node("legacy", "note", "legacy generic node")
    graph.project_pending()
    assert graph.get_node("legacy").graph_kind == "generic"
    store.close()
