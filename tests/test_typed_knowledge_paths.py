from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from lasr.hunt_advisor import _match_packs_for_plan
from lasr.research_scraper import research_knowledge
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

ROOT = Path(__file__).parents[1]


def test_search_does_not_require_dummy_item_id(tmp_path):
    store = EventStore(tmp_path / "typed.db")
    try:
        executor = ToolExecutor(store, "typed-test", tmp_path / "worker",
                               HuntScope(("localhost",)), codemode_enabled=False)
        result = executor.execute("read_pack", {
            "operation": "search_domain_entries", "query": "GraphQL",
        })
        assert result.get("results")
        assert result["results"][0]["id"].startswith("knowledge.")
        legacy = executor.execute("read_pack", {
            "operation": "search_pojun", "query": "GraphQL",
        })
        assert legacy.get("results")
        limited = executor.execute("read_pack", {
            "operation": "search_domain_entries", "query": "GraphQL", "limit": 0,
        })
        assert limited["error"] == "invalid_arguments"
        invalid = executor.execute("read_pack", {
            "operation": "run_script", "item_id": "any"
        })
        assert "search_domain_entries" in invalid["message"]
    finally:
        store.close()


def test_json_flag_is_different_from_human_output():
    query = "knowledge.kb-web-api.graphql-and-batch-endpoint-abuse-826bef4dbf10"
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    human = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "packs", "resolve", query],
        cwd=ROOT, env=env, text=True, capture_output=True, check=True)
    complete = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "packs", "resolve", query, "--json"],
        cwd=ROOT, env=env, text=True, capture_output=True, check=True)
    text = json.loads(complete.stdout)
    assert text["id"] == query
    assert "description:" in human.stdout
    assert query in human.stdout
    assert "source_index" not in human.stdout
    assert '"entry"' not in human.stdout
    assert human.stdout != complete.stdout


def test_mcp_research_topic_returns_selected_typed_entry():
    outcome = research_knowledge(
        "GraphQL", operation="search_domain_entries", limit=1,
    )
    assert outcome["results"][0]["id"].startswith("knowledge.")
    single = research_knowledge(
        "", item_id=outcome["results"][0]["id"], operation="domain_entry",
    )
    assert single["result"]["id"] == outcome["results"][0]["id"]
    assert single["result"]["entry"]
    assert single["result"]["executable"] is False


def test_advisor_emits_a_real_call_to_typed_graph():
    selected = _match_packs_for_plan(
        stack=["graphql"], missed_lanes=[], correlations=[],
        pack_library=None, max_packs=6, include_excerpts=True,
    )
    typed = next(item for item in selected if item.get("id", "").startswith("knowledge."))
    call = typed["read_call"]
    assert call["tool"] == "research_knowledge"
    assert call["arguments"]["operation"] == "domain_entry"
    assert call["arguments"]["item_id"] == typed["id"]
    resolved = research_knowledge(**call["arguments"])
    assert resolved["result"]["id"] == typed["id"]
    assert resolved["result"]["entry"]
