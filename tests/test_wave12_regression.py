"""Regression tests for wave 1 (A6-A8) and wave 2 hardening."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.budget import BudgetExceeded, BudgetLedger, ReservationError
from lasr.dashboard import DashboardServer
from lasr.engine import HuntConfig, HuntEngine
from lasr.evidence_crypto import EvidenceDecryptionError
from lasr.frontier import build_frontier
from lasr.graph import GraphProjection
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.redaction import finalize_report_draft
from lasr.sessions import load_run_state
from lasr.store import EventStore
from lasr.target_memory import load_target_memory
from lasr.tools import HuntScope, ToolExecutor
from lasr.trust_runtime import TrustRuntime


def test_store_wrong_key_rejects_writes_and_preserves_ledger(tmp_path):
    db = tmp_path / "lasr.db"
    good = EventStore(db, evidence_key="right-key")
    try:
        good.append("hunt.note", {"run_id": "r1", "text": "hello"})
        digest = good.put_evidence(b"secret-evidence", "text/plain",
                                   run_id="r1", tool="http_request")
    finally:
        good.close()
    wrong = EventStore(db, evidence_key="wrong-key")
    try:
        with pytest.raises(EvidenceDecryptionError):
            wrong.append("hunt.note", {"run_id": "r1", "text": "corrupt"})
        with pytest.raises(EvidenceDecryptionError):
            wrong.put_evidence(b"other", "text/plain", run_id="r1")
    finally:
        wrong.close()
    reopened = EventStore(db, evidence_key="right-key")
    try:
        events = reopened.list_events()
        assert [e.event_type for e in events] == ["hunt.note", "evidence.stored"]
        assert events[0].payload["text"] == "hello"
        assert reopened.get_evidence(digest) == b"secret-evidence"
    finally:
        reopened.close()


def test_put_evidence_is_atomic_and_dedupes_event(tmp_path):
    store = EventStore(tmp_path / "e.db")
    try:
        d1 = store.put_evidence(b"same", "text/plain", run_id="r", tool="shell")
        d2 = store.put_evidence(b"same", "text/plain", run_id="r", tool="shell")
        assert d1 == d2
        events = [e for e in store.list_events() if e.event_type == "evidence.stored"]
        assert len(events) == 1
        assert len(store.evidence_provenance(d1)) == 2
    finally:
        store.close()


def test_budget_settle_enforces_budget_and_is_atomic(tmp_path):
    store = EventStore(tmp_path / "b.db")
    ledger = BudgetLedger(store)
    ledger.set_budget("objective", "obj", max_cost_usd=0.5)
    reservation = ledger.reserve("obj", "p", estimated_cost_usd=0.1,
                                 estimated_input_tokens=10, estimated_output_tokens=10)
    with pytest.raises(BudgetExceeded):
        ledger.settle(reservation, model="m", input_tokens=10,
                      output_tokens=10, cost_usd=0.9)
    # Completed calls are charged even when they exceed the budget.
    assert ledger.summary(objective_id="obj")["calls"] == 1
    row = ledger.settle(reservation, model="m", input_tokens=10,
                        output_tokens=10, cost_usd=0.2)
    assert row["cost_usd"] == pytest.approx(0.9)
    assert ledger.summary(objective_id="obj")["calls"] == 1
    store.close()


def test_duplicate_action_appends_matching_tool_result(tmp_path):
    store = EventStore(tmp_path / "d.db")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "note.txt").write_text("stable-content", encoding="utf-8")
    tools = ToolExecutor(store=store, run_id="r", workspace=ws,
                         scope=HuntScope.build("http://127.0.0.1:9"))
    ctx = {"role": "worker", "intent_id": "i1"}
    first = tools.execute("read_file", {"path": "note.txt"}, ctx)
    second = tools.execute("read_file", {"path": "note.txt"}, ctx)
    assert first.get("content") == second.get("content") == "stable-content"
    events = list(store.events_by_type(["hunt.tool_call", "hunt.tool_result",
                                        "hunt.duplicate_action"]))
    types = [e.event_type for e in events]
    assert types.count("hunt.tool_call") == 2
    assert types.count("hunt.tool_result") == 2
    assert "hunt.duplicate_action" in types
    store.close()


def test_sessions_and_target_memory_drop_rejected_and_quarantined_findings(tmp_path):
    store = EventStore(tmp_path / "s.db")
    store.append("hunt.started", {"run_id": "r1", "target": "http://127.0.0.1:9",
                                  "goal": "g", "workspace": str(tmp_path)})
    store.append("hunt.finding", {"run_id": "r1", "id": "f1", "title": "keep",
                                  "status": "confirmed", "intent_id": "i1"})
    store.append("hunt.finding", {"run_id": "r1", "id": "f2", "title": "reject-me",
                                  "status": "confirmed", "intent_id": "i2"})
    store.append("hunt.finding", {"run_id": "r1", "id": "f3", "title": "decoy",
                                  "status": "confirmed", "intent_id": "i3"})
    store.append("finding.reviewed", {"run_id": "r1", "finding_id": "f2",
                                      "verdict": "reject", "reasons": ["no proof"]})
    store.append("honeypot.findings_quarantined", {"run_id": "r1",
                                                   "intent_id": "i3",
                                                   "reason": "decoy"})
    state = load_run_state(store, "r1")
    assert [f["id"] for f in state["findings"]] == ["f1"]
    held = {f["id"]: f["status"] for f in state["held_findings"]}
    assert held["f2"] == "held" and held["f3"] == "suspected_decoy"
    memory = load_target_memory(store, "http://127.0.0.1:9", exclude_run_id="new")
    assert {f["id"] for f in memory["findings"]} == {"f1"}
    store.close()


def test_frontier_safe_verdict_is_tested_and_port_host_matches(tmp_path):
    store = EventStore(tmp_path / "f.db")
    store.append("hunt.started", {"run_id": "r1", "target": "http://127.0.0.1:8080",
                                  "goal": "g", "scope": ["127.0.0.1:8080"]})
    store.append("hunt.tool_call", {"run_id": "r1", "tool": "http_request",
                                    "intent_id": "i1", "role": "worker",
                                    "arguments": {"method": "GET",
                                                  "url": "http://127.0.0.1:8080/a"}})
    store.append("hunt.tool_result", {"run_id": "r1", "tool": "http_request",
                                      "intent_id": "i1", "role": "worker",
                                      "result": {"status": 200, "body": "ok"}})
    store.append("hunt.fact", {"run_id": "r1", "text": "safe",
                               "endpoint": "http://127.0.0.1:8080/a",
                               "method": "GET", "identity": "anonymous",
                               "verdict": "safe", "evidence_sha256": "0" * 64,
                               "intent_id": "i1"})
    frontier = build_frontier(store, "r1")
    assert frontier["counts"]["blocked"] == 0
    assert frontier["counts"]["tested"] >= 1
    assert frontier["frontier"]
    store.close()


def test_graph_project_pending_is_atomic_on_failure(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "g.db")
    store.append("graph.node.upserted", {"graph_kind": "g", "node_id": "n1",
                                         "node_type": "file", "label": "a"})
    graph = GraphProjection(store, "g")
    store._db.execute(
        "CREATE TRIGGER fail_offset BEFORE INSERT ON projection_offsets "
        "BEGIN SELECT RAISE(ABORT, 'simulated offset failure'); END")
    store._db.commit()
    with pytest.raises(sqlite3.IntegrityError):
        graph.project_pending()
    store._db.execute("DROP TRIGGER fail_offset")
    store._db.commit()
    assert graph.get_node("n1") is None
    assert graph.last_projected_seq == 0
    assert graph.project_pending() == 1
    assert graph.get_node("n1") is not None
    store.close()


def test_trust_runtime_pre_observation_blocks_exec_but_allows_reads(tmp_path):
    store = EventStore(tmp_path / "t.db")
    runtime = TrustRuntime(store=store, run_id="r", target="http://127.0.0.1:9",
                           allowed_hosts={"127.0.0.1"}, enabled=True)
    try:
        allowed, reason = runtime.check("http_request")
        assert allowed is True and reason == "pre_observation_scope_authorized"
        for tool in ("shell", "execute_code", "write_file"):
            ok, why = runtime.check(tool)
            assert ok is False and "pre_observation_mutation_denied" in why
    finally:
        store.close()


def test_dashboard_redacts_state_and_requires_evidence_provenance(tmp_path):
    db = tmp_path / "dash.db"
    store = EventStore(db)
    store.append("hunt.started", {"run_id": "r1", "target": "http://127.0.0.1:9",
                                  "goal": "g", "workspace": str(tmp_path)})
    store.append("hunt.note", {"run_id": "r1", "text": "ok",
                               "api_key": "super-secret-value-123456"})
    digest = store.put_evidence(b"img", "image/png", run_id="r1", tool="browser")
    store.close()
    server = DashboardServer(tmp_path / "dash.db", port=0).start()
    try:
        import urllib.request
        with urllib.request.urlopen(server.base_url + "/api/state", timeout=5) as resp:
            body = resp.read().decode()
        assert "super-secret-value-123456" not in body
        with urllib.request.urlopen(
                server.base_url + f"/api/evidence/{digest}?run_id=", timeout=5) as resp:
            assert resp.status == 200
        with pytest.raises(Exception):
            urllib.request.urlopen(
                server.base_url + f"/api/evidence/{digest}?run_id=other",
                timeout=5).read()
    finally:
        server.close()


def test_research_scrape_blocks_out_of_scope_before_transport(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setenv("FIRECRAWL_API_KEY", "fc-test-key")
    tools = ToolExecutor(store=EventStore(tmp_path / "r.db"), run_id="r",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build("https://example.test"))
    tools._research_post_json = lambda *a, **k: calls.append(a) or {
        "success": True, "data": {"markdown": "ok", "metadata": {"statusCode": 200}}}
    result = tools.execute("research_scrape", {"url": "http://169.254.169.254/latest"},
                           {"role": "worker", "intent_id": "i1"})
    assert result.get("error")
    assert calls == []
    tools.store.close()
