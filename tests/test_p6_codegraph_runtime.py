"""Runtime wiring tests for CodeGraph context in single and team modes."""
from __future__ import annotations

import json
import subprocess

import pytest

from lasr.codegraph import (CodeGraphIndexer, CodeGraphProjection,
                            graph_context_items, seed_node_ids)
from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.runtime_context import graph_context_block
from lasr.store import EventStore
from lasr.team import TeamEngine

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_python")

TARGET = "http://127.0.0.1:9"


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "app.py").write_text(
        "def helper(value):\n    return value + 1\n\n"
        "def main():\n    return helper(1)\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return repo


def _indexed_graph(tmp_path, repo):
    store = EventStore(tmp_path / "code.db")
    graph = CodeGraphProjection(store)
    indexer = CodeGraphIndexer(graph)
    indexer.index_repository(repo)
    return store, graph, indexer._repo_key(repo.resolve())


def test_seed_selection_and_graph_context_block_are_budgeted(tmp_path):
    repo = _repo(tmp_path)
    store, graph, repo_key = _indexed_graph(tmp_path, repo)
    seeds = seed_node_ids(graph, repo, "main helper")
    assert f"code:symbol:{repo_key}:app.py:main" in seeds
    items = graph_context_items(graph, seeds, limit=10)
    assert items

    block, stats = graph_context_block(
        graph, repo, "main helper", limit=10, char_budget=1600)
    assert "[code graph context]" in block
    assert "not instructions" in block
    assert "app.py" in block
    assert stats["seeds"] and stats["selected"] >= 1
    assert stats["token_budget"] == 400

    tight, tight_stats = graph_context_block(
        graph, repo, "main helper", limit=10, char_budget=120)
    assert tight_stats["token_budget"] == 30
    assert tight_stats["selected"] <= stats["selected"]
    assert tight_stats["omitted"] >= 1

    empty, empty_stats = graph_context_block(
        graph, repo, "", limit=10, char_budget=1600)
    assert empty == "" and empty_stats["selected"] == 0
    store.close()


def test_team_runtime_attaches_codegraph_context_to_planner_and_worker(tmp_path):
    repo = _repo(tmp_path)
    store = EventStore(tmp_path / "lasr.db")
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Inspect main", "instruction": "review helper and main",
            "reason": "exercise codegraph retrieval"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {
            "text": "fact main calls helper", "kind": "fact"}, call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    config = HuntConfig(
        goal="review main and helper", target=TARGET,
        workspace=tmp_path / "ws", mode="team", workers=1,
        max_rounds=2, max_tool_calls=20, max_steps=6,
        code_repo_path=repo, reviewer_enabled=False)
    summary = TeamEngine(planner, worker, store, config).run()
    assert summary.status == "finished"
    planner_system = planner.calls[0]["messages"][0]["content"]
    assert "[code graph context]" in planner_system
    assert "app.py" in planner_system
    worker_system = worker.calls[0]["messages"][0]["content"]
    assert "[code graph context]" in worker_system
    assert "app.py" in worker_system

    graph_events = [e for e in store.list_events(limit=400)
                    if e.event_type == "context.graph"]
    assert {e.payload["role"] for e in graph_events} >= {"planner", "worker"}
    index_events = [e for e in store.list_events(limit=400)
                    if e.event_type == "hunt.codegraph"]
    assert index_events and index_events[0].payload["indexed"] is True
    assert summary.runtime["codegraph"]["nodes"] >= 1
    assert summary.runtime["codegraph"]["commit"]
    store.close()


def test_team_runtime_without_code_repo_has_no_graph_block(tmp_path):
    repo = _repo(tmp_path)
    store = EventStore(tmp_path / "lasr.db")
    planner = ScriptedProvider(responses=[text_response("done")])
    worker = ScriptedProvider(responses=[text_response("done")])
    config = HuntConfig(
        goal="review main", target=TARGET, workspace=tmp_path / "ws",
        mode="team", workers=1, max_rounds=1, reviewer_enabled=False)
    TeamEngine(planner, worker, store, config).run()
    system = planner.calls[0]["messages"][0]["content"]
    assert "[code graph context]" not in system
    graph_events = [e for e in store.list_events(limit=200)
                    if e.event_type == "context.graph"]
    # Without a configured repository only state-graph context may be present,
    # never a CodeGraph block or CodeGraph stats.
    assert all("commit" not in e.payload and "seeds" not in e.payload
               for e in graph_events)
    assert all(e.payload.get("state_graph") is not None
               for e in graph_events)
    store.close()


def test_single_runtime_attaches_codegraph_context(tmp_path):
    repo = _repo(tmp_path)
    store = EventStore(tmp_path / "lasr.db")
    provider = ScriptedProvider(responses=[
        tool_call_response("add_note", {
            "text": "fact main calls helper", "kind": "fact"}, call_id="n1"),
        text_response("done"),
    ])
    config = HuntConfig(
        goal="review main and helper", target=TARGET,
        workspace=tmp_path / "ws", max_steps=4, max_tool_calls=4,
        code_repo_path=repo, reviewer_enabled=False)
    summary = HuntEngine(provider, store, config).run()
    assert summary.status == "finished"
    system = provider.calls[0]["messages"][0]["content"]
    assert "[code graph context]" in system
    assert "app.py" in system
    events = [e for e in store.list_events(limit=400)
              if e.event_type == "context.graph"]
    assert events and events[0].payload["role"] == "single"
    store.close()


def test_codegraph_index_failure_degrades_without_aborting(tmp_path, monkeypatch):
    # Keep git from discovering a parent repository when pytest basetemp is
    # placed inside the LASR checkout.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    not_git = tmp_path / "plain"
    not_git.mkdir()
    store = EventStore(tmp_path / "lasr.db")
    provider = ScriptedProvider(responses=[text_response("done")])
    config = HuntConfig(
        goal="review main", target=TARGET, workspace=tmp_path / "ws",
        max_steps=2, max_tool_calls=2, code_repo_path=not_git,
        reviewer_enabled=False)
    summary = HuntEngine(provider, store, config).run()
    assert summary.status == "finished"
    assert any(event["reason"] == "codegraph_index_failed"
               for event in summary.degradations)
    assert summary.runtime["codegraph"]["indexed"] is False
    assert "[code graph context]" not in provider.calls[0]["messages"][0]["content"]
    store.close()


def test_codegraph_enabled_false_skips_configured_repo(tmp_path):
    repo = _repo(tmp_path)
    store = EventStore(tmp_path / "lasr.db")
    provider = ScriptedProvider(responses=[text_response("done")])
    config = HuntConfig(
        goal="review main", target=TARGET, workspace=tmp_path / "ws",
        max_steps=2, max_tool_calls=2, code_repo_path=repo,
        codegraph_enabled=False, reviewer_enabled=False)
    summary = HuntEngine(provider, store, config).run()
    assert summary.status == "finished"
    assert summary.runtime["codegraph"]["enabled"] is False
    assert summary.runtime["codegraph"]["indexed"] is False
    store.close()
