from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from lasr.pack_graph import PackGraph
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


ROOT = Path(__file__).resolve().parents[1]


def test_read_pack_tool_resolves_original_entry_and_neighbors(tmp_path):
    store = EventStore(tmp_path / "events.db")
    executor = ToolExecutor(store, "integration-run", tmp_path / "workspace",
                           HuntScope(("localhost",)), codemode_enabled=False)
    matches = executor.execute("read_pack", {
        "operation": "search_domain_entries", "query": "GraphQL batch",
    })
    assert matches["tool"] == "read_pack"
    assert matches["results"]
    target = matches["results"][0]
    read = executor.execute("read_pack", {"operation": "domain_entry", "item_id": target["id"]})
    assert read["id"].startswith("knowledge.kb-web-api.")
    assert "graphql" in read["entry"]["title"].lower()
    assert read["entry"]["checks"]
    assert read["executable"] is False
    assert read["resolution"] == "typed_bounded_read_only"
    assert all("executable" not in entry for entry in read["neighbors"])
    store.close()


def test_tool_exact_expert_taxonomy_and_bounded_closure(tmp_path):
    store = EventStore(tmp_path / "events.db")
    executor = ToolExecutor(store, "integration-run", tmp_path / "workspace",
                           HuntScope(("localhost",)), codemode_enabled=False)
    expert = executor.execute("read_pack", {
        "operation": "expert", "item_id": "expert.vuln_ssrf",
    })
    assert expert["agents"]["item_id"] == "plumb/experts/vuln_ssrf/AGENTS.md"
    assert expert["checks"]["item_id"] == "plumb/experts/vuln_ssrf/checks.md"
    artex = executor.execute("read_pack", {"operation": "taxonomy", "item_id": "CWE-862"})
    assert artex["id"] == "taxonomy.cwe/CWE-862"
    closure = executor.execute("read_pack", {
        "operation": "expand", "item_id": "expert.vuln_ssrf", "max_nodes": 8,
    })
    assert closure["node_ids"][0] == "expert.vuln_ssrf"
    assert closure["missing_dependencies"] == []
    assert all(not node.get("executable", False) for node in closure["nodes"])
    assert closure["max_nodes"] == 8
    top_only = executor.execute("read_pack", {
        "operation": "expand", "item_id": "expert.vuln_ssrf", "max_depth": 0,
    })
    assert top_only["node_ids"] == ["expert.vuln_ssrf"]
    too_small = executor.execute("read_pack", {
        "operation": "search_domain_entries", "query": "GraphQL", "limit": 0,
    })
    assert too_small["error"] == "invalid_arguments"
    store.close()


def test_cli_resolves_typed_entry_and_rejects_unknown():
    valid_id = next(
        entry["id"] for entry in PackGraph.load().list_pojun_entries()
        if "GraphQL" in entry["title"]
    )
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    good = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "packs", "resolve", valid_id, "--json"],
        cwd=ROOT, env=env, text=True, capture_output=True, timeout=30, check=True)
    parsed = json.loads(good.stdout)
    assert parsed["id"] == valid_id
    assert parsed["executable"] is False
    unknown = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "packs", "resolve", "CWE-999999", "--json"],
        cwd=ROOT, env=env, text=True, capture_output=True)
    assert unknown.returncode == 2
    assert "no exact record" in unknown.stderr
    assert not unknown.stdout.strip()


def test_invalid_typed_operation_does_not_replace_legacy_read_behavior(tmp_path):
    store = EventStore(tmp_path / "events.db")
    executor = ToolExecutor(store, "integration-run", tmp_path / "workspace",
                           HuntScope(("localhost",)), codemode_enabled=False)
    invalid = executor.execute("read_pack", {
        "operation": "run_upstream_script", "item_id": "plumb.expert.vuln_ssrf",
    })
    assert invalid["error"] == "invalid_operation"
    legacy = executor.execute("read_pack", {"item_id": "artex/data/cwe.json", "max_chars": "200"})
    assert legacy["item_id"] == "artex/data/cwe.json"
    assert "content" in legacy
    store.close()
