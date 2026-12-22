import pytest

from lasr.models import ContextItem
from lasr.retrieval import BM25Index, CallableEmbeddingBackend, HybridRetriever


def test_bm25_retrieves_relevant_context():
    items = [
        ContextItem("auth", "code", "authorization check object ownership endpoint"),
        ContextItem("sql", "code", "parameterized SQL query database repository"),
        ContextItem("css", "asset", "stylesheet and frontend colors"),
    ]
    hits = BM25Index(items).search("authorization object ownership")
    assert hits[0][0] == "auth"


def test_local_hashing_embedding_does_not_alias_bucket_sign():
    from lasr.retrieval import LocalHashingEmbeddingBackend, _cosine
    backend = LocalHashingEmbeddingBackend(dim=256)
    left, right = backend.embed([
        "completely unrelated sentence about weather",
        "database migration rollback procedure",
    ])
    assert abs(_cosine(left, right)) < 0.3
    same = backend.embed(["identical text", "identical text"])
    assert _cosine(same[0], same[1]) == pytest.approx(1.0)


def test_bm25_rejects_duplicate_ids():
    items = [ContextItem("same", "fact", "one"), ContextItem("same", "fact", "two")]
    with pytest.raises(ValueError, match="unique"):
        BM25Index(items)


def test_rrf_fuses_lexical_semantic_and_graph_rankings():
    items = [
        ContextItem("lexical", "fact", "password reset token expiry"),
        ContextItem("semantic", "fact", "account recovery credential renewal"),
        ContextItem("graph", "code", "unrelated source node"),
    ]
    embeddings = CallableEmbeddingBackend("test-embedder", lambda texts: [
        [1.0, 0.0] if "recovery" in text or "password reset" in text else [0.0, 1.0]
        for text in texts
    ])
    hits = HybridRetriever(embedding_backend=embeddings).retrieve(
        "password reset", items, graph_scores={"graph": 1.0}, limit=3)
    assert {hit.item_id for hit in hits} == {"lexical", "semantic", "graph"}
    assert hits[0].score == 1.0
    assert "semantic" in hits[0].ranks


def test_graph_aware_ranking_uses_bounded_neighborhood(tmp_path):
    from lasr.graph import GraphProjection
    from lasr.store import EventStore

    store = EventStore(tmp_path / "retrieval.db")
    graph = GraphProjection(store)
    graph.upsert_node("seed", "symbol", "entry")
    graph.upsert_node("near", "symbol", "near")
    graph.upsert_node("far", "symbol", "far")
    graph.upsert_node("outside", "symbol", "outside")
    graph.add_edge("seed", "near", "calls")
    graph.add_edge("near", "far", "calls")
    graph.add_edge("far", "outside", "calls")
    scores = HybridRetriever.graph_scores(graph, ["seed"], {"near-item": "near", "far-item": "far", "outside-item": "outside"}, max_depth=2)
    assert scores == {"near-item": 0.5, "far-item": 1 / 3}
    store.close()


def test_retriever_rejects_non_finite_embedding_values():
    bad = CallableEmbeddingBackend("bad", lambda texts: [[float("nan"), 0.0] for _ in texts])
    items = [ContextItem("one", "fact", "some content")]
    with pytest.raises(ValueError, match="finite"):
        HybridRetriever(embedding_backend=bad).retrieve("query", items)
