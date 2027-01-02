from __future__ import annotations

import pytest

from lasr.research_scraper import ResearchScraperError, research_knowledge
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from scripts.measure_typed_retrieval import measure


def test_measurement_preserves_original_entry_and_counts_input():
    summary = measure()
    assert summary["record_identity_exact"] is True
    assert summary["keys_match_original_source"] is True
    assert summary["selected_id"].startswith("knowledge.")
    assert len(summary["source_sha256"]) == 64
    assert summary["raw_container_records"] > summary["focused_records"] == 1
    assert summary["focused_record_json_bytes"] < summary["raw_container_json_bytes"]
    assert summary["raw_minus_focused_bytes"] == (
        summary["raw_container_json_bytes"] - summary["focused_record_json_bytes"]
    )
    assert summary["raw_minus_focused_bytes"] > 0
    assert summary["input_fraction"] < 1
    assert summary["focused_lookup_excludes_neighbors"] is True
    assert summary["source_unchanged"] is True
    assert "tokenizer" in summary["no_token_count_claim"]


def test_include_neighbors_type_is_not_silently_truthy(tmp_path):
    selected = research_knowledge(
        "GraphQL batch", operation="search_domain_entries", limit=1,
    )
    entry_id = selected["results"][0]["id"]
    with pytest.raises(ResearchScraperError, match="boolean"):
        research_knowledge(
            "", item_id=entry_id, operation="domain_entry",
            include_neighbors="false",
        )

    store = EventStore(tmp_path / "bool-guard.db")
    try:
        tools = ToolExecutor(
            store, "bool-guard", tmp_path / "worker",
            HuntScope(("localhost",)), codemode_enabled=False,
        )
        result = tools.execute("read_pack", {
            "item_id": entry_id, "operation": "domain_entry",
            "include_neighbors": "false",
        })
        assert result["error"] == "invalid_arguments"
    finally:
        store.close()
