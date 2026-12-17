"""Hermetic tests for qualified observations, blind-spot frontier, scoped snapshots."""
from __future__ import annotations

import json

import pytest

from lasr.blackboard import Blackboard, BlackboardError
from lasr.engine import HuntConfig
from lasr.frontier import build_frontier
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import Intent, TeamEngine


def test_conclusive_fact_requires_identity_and_evidence(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    sha = store.put_evidence(b"HTTP 403 for alice\n", "text/plain")
    board = Blackboard(store=store, run_id="run-1")
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("GET /admin blocked", verdict="blocked",
                       evidence_sha256=sha)
    assert exc.value.code == "unqualified_conclusion"
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("GET /admin blocked for alice", identity="alice",
                       verdict="blocked")
    assert exc.value.code == "unqualified_conclusion"
    fact = board.add_fact(
        "GET /admin blocked for alice", identity="alice", method="GET",
        endpoint="GET https://lab.test/admin", status=403, verdict="blocked",
        evidence_sha256=sha, quote="403 for alice",
        untested_identities=["bob"])
    assert fact["identity"] == "alice"
    assert fact["method"] == "GET"
    assert fact["status"] == 403
    assert fact["untested_identities"] == ["bob"]
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("conflicting qualification", identity="alice",
                       untested_identities=["alice"], verdict="tested",
                       evidence_sha256=sha)
    assert exc.value.code == "invalid_observation"
    snap = board.snapshot(identity="bob")
    assert all(e.get("identity") != "alice" for e in snap["facts"])
    store.close()


def _store_with_admin_run(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {
        "run_id": "run-1", "goal": "check admin", "target": "https://lab.test/",
        "scope": ["lab.test"]})
    store.append("hunt.intent_created", {
        "id": "i1", "title": "access control check on /admin",
        "instruction": "GET /admin as alice", "reason": "idor hypothesis",
        "skill": "", "specialist": "", "depends_on": [], "status": "pending"})
    store.append("hunt.tool_call", {
        "run_id": "run-1", "role": "worker", "intent_id": "i1",
        "tool": "http_request",
        "arguments": {"method": "GET", "url": "https://lab.test/admin",
                      "identity": "alice"}})
    store.append("hunt.tool_result", {
        "run_id": "run-1", "role": "worker", "intent_id": "i1",
        "tool": "http_request", "status": "completed",
        "result": {"status": 403, "evidence_sha256": "a" * 64}})
    sha = store.put_evidence(b"HTTP 403 for alice\n", "text/plain")
    store.append("hunt.fact", {
        "run_id": "run-1", "id": "f1", "kind": "fact",
        "text": "GET /admin blocked for alice", "identity": "alice",
        "method": "GET", "endpoint": "GET https://lab.test/admin",
        "status": 403, "verdict": "blocked", "category": "access_control",
        "confidence": "observed", "evidence_sha256": sha,
        "untested_identities": ["bob"], "intent_id": "i1", "role": "worker"})
    return store


def test_frontier_isolates_verdicts_by_identity(tmp_path):
    store = _store_with_admin_run(tmp_path)
    view = build_frontier(store, "run-1", identities=["alice", "bob"],
                          frontier_limit=500)
    cells = {(c["endpoint"], c["identity"], c["vuln_class"]): c["verdict"]
             for c in view["frontier"]}
    assert view["counts"]["total"] > 0
    assert not view["saturated"]
    # Alice's qualified 403 blocks only her access_control cell; Bob's same
    # endpoint/class cell must stay untested (still in the frontier).
    assert cells[("GET lab.test/admin", "alice", "access_control")] == "blocked"
    assert cells[("GET lab.test/admin", "bob", "access_control")] == "untested"
    store.close()


def _team(tmp_path, planner, worker, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues",
                        target="http://127.0.0.1:9",
                        workspace=tmp_path / "ws", mode="team", **overrides)
    return TeamEngine(planner, worker, store, config), store


def test_worker_snapshot_is_intent_scoped_and_planner_delta(tmp_path):
    planner = ScriptedProvider(responses=[text_response("noop")])
    worker = ScriptedProvider(responses=[text_response("noop")])
    engine, store = _team(tmp_path, planner, worker)
    board = engine._blackboard()
    board.add_fact("alpha endpoint seen", intent_id="intent-a", role="worker")
    board.add_fact("beta endpoint seen", intent_id="intent-b", role="worker")
    intent = Intent(id="intent-a", title="Alpha", instruction="check alpha")
    scoped = json.loads(engine._state_snapshot(intent))
    assert scoped["scope_mode"] == "worker_intent"
    texts = [f["text"] for f in scoped["facts"]]
    assert "alpha endpoint seen" in texts
    assert "beta endpoint seen" not in texts
    first = json.loads(engine._state_snapshot())
    assert first["scope_mode"] == "planner_delta"
    assert {d["text"] for d in first["delta"]} >= {
        "alpha endpoint seen", "beta endpoint seen"}
    second = json.loads(engine._state_snapshot())
    assert second["delta"] == []
    store.close()


def test_frontier_gate_vetoes_first_planner_conclude(tmp_path):
    planner = ScriptedProvider(responses=[
        tool_call_response("conclude", {"summary": "done", "reason": "x"},
                           call_id="c1"),
        tool_call_response("conclude", {"summary": "done", "reason": "x"},
                           call_id="c2"),
        text_response("noop"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[text_response("noop")],
                              model="worker-model")
    engine, store = _team(tmp_path, planner, worker, max_rounds=4)
    sha = store.put_evidence(b"HTTP 403 for alice\n", "text/plain")
    store.append("hunt.fact", {
        "run_id": engine.run_id, "id": "seed-blocked", "kind": "fact",
        "text": "GET / blocked for alice", "identity": "alice",
        "method": "GET", "endpoint": "GET http://127.0.0.1:9/",
        "status": 403, "verdict": "blocked", "confidence": "observed",
        "evidence_sha256": sha, "intent_id": None, "role": "worker"})
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.rounds == 2
    opens = [e.payload for e in store.list_events(limit=500)
             if e.event_type == "hunt.frontier_open"]
    assert len(opens) == 1
    assert summary.frontier["counts"]["actionable"] > 0
    store.close()
