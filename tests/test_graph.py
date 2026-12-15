from lasr.graph import GraphProjection
from lasr.store import EventStore


def test_graph_neighborhood_and_revision_staleness(tmp_path):
    store = EventStore(tmp_path / "graph.db")
    graph = GraphProjection(store)
    graph.upsert_node("repo", "repository", "repo", source_revision="a1")
    graph.upsert_node("file", "file", "app.py", source_revision="a1")
    graph.upsert_node("fn", "function", "handler", source_revision="a1")
    graph.add_edge("repo", "file", "contains")
    graph.add_edge("file", "fn", "defines")
    assert [x.node_id for x in graph.neighborhood("repo", depth=2)] == ["repo", "file", "fn"]
    assert graph.mark_revision_stale("file", "b2") == 1
    assert graph.get_node("file").stale
    store.close()


def test_graph_projection_can_be_rebuilt_from_events(tmp_path):
    store = EventStore(tmp_path / "rebuild.db")
    graph = GraphProjection(store)
    graph.upsert_node("repo", "repository", "repo", source_revision="a1")
    graph.upsert_node("file", "file", "app.py", source_revision="a1")
    graph.add_edge("repo", "file", "contains")
    graph.mark_revision_stale("file", "b2")
    with store._db:
        store._db.execute("DELETE FROM graph_edges")
        store._db.execute("DELETE FROM graph_nodes")
    graph.rebuild()
    assert graph.get_node("file").stale
    assert [x.node_id for x in graph.neighborhood("repo", depth=1)] == ["repo", "file"]
    store.close()
