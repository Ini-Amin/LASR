"""Hermetic tests for qualified observations, blind-spot frontier, scoped snapshots."""
from __future__ import annotations

import json

import pytest

from lasr.blackboard import Blackboard, BlackboardError
from lasr.engine import HuntConfig
from lasr.frontier import _match_endpoint, build_frontier
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import Intent, TeamEngine


def test_match_endpoint_requires_method_and_path_boundary():
    rows = ["GET lab.test/admin", "POST lab.test/admin",
            "GET lab.test/api/user"]
    assert _match_endpoint("GET https://lab.test/admin", rows) == \
        "GET lab.test/admin"
    assert _match_endpoint("POST https://lab.test/admin", rows, "GET") == ""
    assert _match_endpoint("GET https://lab.test/administrator", rows,
                           "GET") == ""
    assert _match_endpoint("GET https://other.test/admin", rows, "GET") == ""
    assert _match_endpoint("GET /api/username", rows, "GET") == ""
    assert _match_endpoint("GET /api/user", rows, "GET") == \
        "GET lab.test/api/user"
    assert _match_endpoint("GET /admin blocked for alice", rows, "GET") == \
        "GET lab.test/admin"
    assert _match_endpoint("GET /admin/users", rows, "GET") == \
        "GET lab.test/admin"
    assert _match_endpoint("/admin", rows, "GET") == ""


def test_frontier_ignores_events_without_matching_run_id(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {
        "run_id": "run-1", "goal": "check admin",
        "target": "https://lab.test/admin", "scope": ["lab.test"]})
    sha = store.put_evidence(b"HTTP 200 OK\n", "text/plain")
    for fid, run_id in (("leak-norun", None), ("leak-other", "run-2")):
        payload = {
            "id": fid, "kind": "fact", "text": "GET /admin allowed",
            "identity": "alice", "method": "GET",
            "endpoint": "GET https://lab.test/admin", "status": 200,
            "verdict": "tested", "category": "access_control",
            "confidence": "observed", "evidence_sha256": sha,
            "intent_id": "i1", "role": "worker"}
        if run_id:
            payload["run_id"] = run_id
        store.append("hunt.fact", payload)
    view = build_frontier(store, "run-1", identities=["alice"],
                          frontier_limit=500)
    assert view["counts"]["tested"] == 0
    cells = {(c["endpoint"], c["identity"], c["vuln_class"]): c["verdict"]
             for c in view["frontier"]}
    assert cells[("GET lab.test/admin", "alice", "access_control")] == "untested"
    store.close()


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


def test_frontier_tool_error_does_not_close_cell(tmp_path):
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
        "tool": "http_request", "status": "failed",
        "result": {"error": "request_failed", "url": "https://lab.test/admin"}})
    view = build_frontier(store, "run-1", identities=["alice"],
                          frontier_limit=500)
    cells = {(c["endpoint"], c["identity"], c["vuln_class"]): c["verdict"]
             for c in view["frontier"]}
    assert cells[("GET lab.test/admin", "alice", "access_control")] == "untested"
    assert view["counts"]["tested"] == 0
    assert view["reachability"]["endpoints"] == 0
    assert view["universal_coverage"] is False
    store.close()


def test_frontier_marks_waf_blocks_distinct_from_app_403(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {
        "run_id": "run-1", "goal": "check admin", "target": "https://lab.test/",
        "scope": ["lab.test"]})
    store.append("hunt.intent_created", {
        "run_id": "run-1",
        "id": "i1", "title": "access control check on /admin",
        "instruction": "GET /admin as alice", "reason": "idor hypothesis",
        "skill": "", "specialist": "", "depends_on": [], "status": "pending"})
    for path, canary in (
            ("/admin", [{"signal": "waf_blocking", "vendor": "cloudflare",
                         "confidence": "high"}]),
            ("/account", [])):
        store.append("hunt.tool_call", {
            "run_id": "run-1", "role": "worker", "intent_id": "i1",
            "tool": "http_request",
            "arguments": {"method": "GET",
                          "url": f"https://lab.test{path}",
                          "identity": "alice"}})
        result = {"status": 403, "evidence_sha256": "a" * 64}
        if canary:
            result["_canary"] = canary
        store.append("hunt.tool_result", {
            "run_id": "run-1", "role": "worker", "intent_id": "i1",
            "tool": "http_request", "status": "completed", "result": result})
    view = build_frontier(store, "run-1", identities=["alice"],
                          frontier_limit=500)
    cells = {(c["endpoint"], c["vuln_class"]): c for c in view["frontier"]}
    waf_cell = cells[("GET lab.test/admin", "access_control")]
    app_cell = cells[("GET lab.test/account", "access_control")]
    assert waf_cell["verdict"] == "blocked"
    assert waf_cell["blocked_by"] == "waf"
    assert waf_cell["waf_vendor"] == "cloudflare"
    assert app_cell["verdict"] == "blocked"
    assert app_cell["blocked_by"] == "app"
    assert app_cell["waf_vendor"] == ""
    assert view["counts"]["waf_blocked"] == 1
    store.close()


def test_frontier_reachability_distinguishes_partial_from_universal(tmp_path):
    store = _store_with_admin_run(tmp_path)
    view = build_frontier(store, "run-1", identities=["alice", "bob"],
                          frontier_limit=500)
    assert view["reachability"]["endpoints"] == 0  # alice blocked, bob untested
    assert view["universal_coverage"] is False
    store.append("hunt.tool_call", {
        "run_id": "run-1", "role": "worker", "intent_id": "i1",
        "tool": "http_request",
        "arguments": {"method": "GET", "url": "https://lab.test/admin",
                      "identity": "bob"}})
    store.append("hunt.tool_result", {
        "run_id": "run-1", "role": "worker", "intent_id": "i1",
        "tool": "http_request", "status": "completed",
        "result": {"status": 200, "evidence_sha256": "b" * 64}})
    view = build_frontier(store, "run-1", identities=["alice", "bob"],
                          frontier_limit=500)
    assert view["reachability"]["endpoints"] == 1
    assert view["counts"]["tested"] > 0
    assert view["universal_coverage"] is False
    store.close()


def test_frontier_gate_vetoes_all_untested_conclude(tmp_path):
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
    store.append("hunt.tool_call", {
        "run_id": engine.run_id, "role": "worker", "intent_id": None,
        "tool": "http_request",
        "arguments": {"method": "GET", "url": "http://127.0.0.1:9/admin"}})
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.rounds == 2
    opens = [e.payload for e in store.list_events(limit=500)
             if e.event_type == "hunt.frontier_open"]
    assert len(opens) == 1
    assert summary.frontier_open is True
    assert summary.universal_coverage is False
    assert summary.frontier["counts"]["actionable"] > 0
    store.close()


def test_frontier_no_claimable_intents_records_open_frontier(tmp_path):
    planner = ScriptedProvider(responses=[text_response("nothing to add"),
                                          text_response("nothing to add")],
                               model="planner-model")
    worker = ScriptedProvider(responses=[], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, max_rounds=2)
    store.append("hunt.tool_call", {
        "run_id": engine.run_id, "role": "worker", "intent_id": None,
        "tool": "http_request",
        "arguments": {"method": "GET", "url": "http://127.0.0.1:9/admin"}})
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.frontier_open is True
    opens = [e.payload for e in store.list_events(limit=500)
             if e.event_type == "hunt.frontier_open"]
    assert opens and opens[-1]["reason"] == "no_claimable_intents"
    store.close()


def test_conclusive_text_denied_requires_identity_and_evidence(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    sha = store.put_evidence(b"HTTP 403 for alice\n", "text/plain")
    board = Blackboard(store=store, run_id="run-1")
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("Access denied to /admin", evidence_sha256=sha)
    assert exc.value.code == "unqualified_conclusion"
    with pytest.raises(BlackboardError) as exc:
        board.add_fact("Access denied to /admin for alice", identity="alice")
    assert exc.value.code == "unqualified_conclusion"
    fact = board.add_fact("Access denied to /admin for alice", identity="alice",
                          evidence_sha256=sha)
    assert fact["identity"] == "alice"
    store.close()


def test_evidence_metadata_must_match_source_tool_result(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {
        "run_id": "run-1", "goal": "check admin", "target": "https://lab.test/",
        "scope": ["lab.test"]})
    sha = store.put_evidence(b"HTTP/1.1 403 Forbidden\n", "text/plain")
    store.append("hunt.tool_call", {
        "run_id": "run-1", "role": "worker", "intent_id": "i1",
        "tool": "http_request",
        "arguments": {"method": "GET", "url": "https://lab.test/admin",
                      "identity": "alice"}})
    store.append("hunt.tool_result", {
        "run_id": "run-1", "role": "worker", "intent_id": "i1",
        "tool": "http_request", "status": "completed",
        "result": {"status": 403, "evidence_sha256": sha}})
    board = Blackboard(store=store, run_id="run-1")
    fact = board.add_fact(
        "GET /admin blocked for alice", identity="alice", method="GET",
        endpoint="GET https://lab.test/admin", status=403, verdict="blocked",
        evidence_sha256=sha, quote="403 Forbidden")
    assert fact["status"] == 403
    for kwargs in (
            {"identity": "bob", "method": "GET", "endpoint": "GET https://lab.test/admin", "status": 403},
            {"identity": "alice", "method": "POST", "endpoint": "GET https://lab.test/admin", "status": 403},
            {"identity": "alice", "method": "GET", "endpoint": "GET https://lab.test/other", "status": 403},
            {"identity": "alice", "method": "GET", "endpoint": "GET https://lab.test/admin", "status": 200}):
        with pytest.raises(BlackboardError) as exc:
            board.add_fact("mismatched observation", verdict="blocked",
                           evidence_sha256=sha, **kwargs)
        assert exc.value.code == "evidence_metadata_mismatch"
    store.close()


def test_snapshot_conditions_and_delta_do_not_drop_entries(tmp_path):
    planner = ScriptedProvider(responses=[text_response("noop")])
    worker = ScriptedProvider(responses=[text_response("noop")])
    engine, store = _team(tmp_path, planner, worker)
    board = engine._blackboard()
    sha = store.put_evidence(b"HTTP 200 OK\n", "text/plain")
    board.add_fact("conditioned fact", identity="alice", method="GET",
                   endpoint="GET http://127.0.0.1:9/", status=200,
                   conditions={"header": "X-Test: 1"},
                   evidence_sha256=sha)
    first = json.loads(engine._state_snapshot())
    assert first["facts"][-1]["conditions"] == {"header": "X-Test: 1"}
    for i in range(25):
        board.add_fact(f"delta-fact-{i}")
    seen: set[str] = set()
    for _ in range(6):
        snap = json.loads(engine._state_snapshot())
        seen.update(d["text"] for d in snap["delta"])
    assert {f"delta-fact-{i}" for i in range(25)} <= seen
    store.close()


def test_snapshot_cap_keeps_valid_json(tmp_path):
    planner = ScriptedProvider(responses=[text_response("noop")])
    worker = ScriptedProvider(responses=[text_response("noop")])
    engine, store = _team(tmp_path, planner, worker, snapshot_char_cap=1_000)
    for i in range(30):
        engine._blackboard().add_fact(f"fact {i} " + "y" * 500)
    snapshot = engine._state_snapshot()
    assert len(snapshot) <= 1_000
    parsed = json.loads(snapshot)
    assert parsed["scope_mode"] == "planner_delta"
    store.close()


def test_snapshot_benchmark_long_horizon_fixture(tmp_path):
    import time
    planner = ScriptedProvider(responses=[text_response("noop")])
    worker = ScriptedProvider(responses=[text_response("noop")])
    engine, store = _team(tmp_path, planner, worker, snapshot_char_cap=12_000)
    board = engine._blackboard()
    for i in range(20):
        for j in range(10):
            board.add_fact(
                f"intent-{i} fact-{j} " + "detail " * 20,
                intent_id=f"intent-{i}", role="worker")
    intent = Intent(id="intent-7", title="Seven", instruction="check seven")
    started = time.monotonic()
    planner_snap = engine._state_snapshot()
    worker_snap = engine._state_snapshot(intent)
    elapsed = time.monotonic() - started
    full_dump = json.dumps(board.entries)
    assert len(planner_snap) <= 12_000
    assert len(worker_snap) <= 12_000
    assert len(worker_snap) < len(full_dump)
    assert len(planner_snap) < len(full_dump)
    assert elapsed < 5.0, f"snapshot benchmark took {elapsed:.3f}s"
    store.close()


def test_tight_snapshot_cap_delivers_delta_over_snapshots(tmp_path):
    planner = ScriptedProvider(responses=[text_response("noop")])
    worker = ScriptedProvider(responses=[text_response("noop")])
    engine, store = _team(tmp_path, planner, worker, snapshot_char_cap=2500)
    board = engine._blackboard()
    for i in range(25):
        board.add_fact(f"delta-fact-{i} " + "z" * 100)
    seen: set[str] = set()
    for _ in range(30):
        snap = json.loads(engine._state_snapshot())
        seen.update(str(d["text"]).split(" ")[0]
                    for d in snap.get("delta", []))
    assert {f"delta-fact-{i}" for i in range(25)} <= seen
    store.close()


def test_rank_expansions_scores_untested_cells(tmp_path):
    from lasr.frontier import rank_expansions
    store = EventStore(tmp_path / "lasr.db")
    try:
        store.append("hunt.started", {
            "run_id": "run-rank", "goal": "check admin",
            "target": "https://lab.test/admin", "scope": ["lab.test"]})
        ranked = rank_expansions(store, "run-rank", limit=5)
    finally:
        store.close()
    assert ranked["run_id"] == "run-rank"
    assert ranked["counts"]["total"] > 0
    assert len(ranked["ranked"]) == 5
    scores = [r["score"] for r in ranked["ranked"]]
    assert scores == sorted(scores, reverse=True)
    assert all(r["reasons"] for r in ranked["ranked"])
    assert all(r["verdict"] in {"untested", "blocked"}
               for r in ranked["ranked"])
