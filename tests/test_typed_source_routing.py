from __future__ import annotations

from lasr import hunt_advisor as advisor
from lasr.pack_graph import PackGraph


TARGET = "knowledge.kb-web-api.graphql-and-batch-endpoint-abuse-826bef4dbf10"


def test_typed_route_preserves_lexical_score_and_source():
    row = PackGraph.load().read_domain_entry(TARGET)
    source_id = row["source_item_id"]
    by_id = {
        source_id: {
            "id": source_id,
            "item_id": source_id,
            "score": 0.1,
            "read_call": {"tool": "research_knowledge", "arguments": {}},
        }
    }
    advisor._upgrade_to_typed_pack_results(by_id, [("observation", "graphql")])
    result = by_id[source_id]
    assert result["id"] == TARGET
    assert result["source_item_id"] == source_id
    assert result["source_sha256"] == row["source_sha256"]
    assert result["typed_entry"] == row["entry"]
    assert result["score"] == 0.1
    assert result["matched_reasons"] == ["observation"]
    assert result["read_call"]["arguments"] == {
        "item_id": TARGET,
        "operation": "domain_entry",
        "include_neighbors": False,
    }


def test_graph_candidate_uses_its_actual_lexical_match_score():
    graph = PackGraph.load()
    hits = graph.search_domain_entries("graphql", limit=3)
    assert hits and hits[0]["match_score"] > 0
    by_id: dict[str, dict] = {}
    advisor._upgrade_to_typed_pack_results(by_id, [("observation", "graphql")])
    source_id = hits[0]["source_item_id"]
    assert by_id[source_id]["score"] == hits[0]["match_score"]
    assert by_id[source_id]["source_sha256"] == hits[0]["source_sha256"]


def test_no_match_does_not_add_typed_candidates():
    assert not PackGraph.load().search_domain_entries("zzzz_nonexistent_xyz")
    by_id: dict[str, dict] = {}
    advisor._upgrade_to_typed_pack_results(
        by_id, [("observation", "zzzz_nonexistent_xyz")])
    assert by_id == {}
