"""Hermetic tests for HTTP method semantics and tool-call status recording."""
from __future__ import annotations

import json

from lasr.gate import ExecutionGate
from lasr.http_semantics import method_semantics
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


def test_method_semantics_separates_safe_idempotent_and_replay_safe():
    get = method_semantics("GET")
    assert get == {"method": "GET", "safe": True, "idempotent": True,
                   "replay_safe": False}
    assert method_semantics("head")["safe"] is True
    assert method_semantics("OPTIONS")["idempotent"] is True
    put = method_semantics("PUT")
    assert put["safe"] is False and put["idempotent"] is True
    assert put["replay_safe"] is False
    post = method_semantics("POST")
    assert post["safe"] is False and post["idempotent"] is False
    assert method_semantics("PATCH")["idempotent"] is False
    assert method_semantics("MADEUP") == {
        "method": "MADEUP", "safe": False, "idempotent": False,
        "replay_safe": False}
    assert method_semantics("GET", replay_safe=True)["replay_safe"] is True


def test_gate_does_not_treat_get_as_low_risk(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build("http://127.0.0.1:9")
    gate = ExecutionGate(store=store, run_id="r", scope=scope,
                         identify=("X-Bug-Bounty", "Ini-Amin"),
                         workspace=tmp_path / "ws", approval_mode="allow")
    for method in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE"):
        decision = gate.check("http_request", {
            "method": method, "url": "http://127.0.0.1:9/"})
        assert decision.risk_level == "medium", method
        signals = {item["signal"]: item for item in decision.signals}
        assert "http_method_semantics" in signals
        assert signals["http_method_semantics"]["replay_safe"] is False
    store.close()


def test_tool_call_and_result_record_status_and_call_id(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="r", workspace=tmp_path / "ws",
                         scope=HuntScope.build("http://127.0.0.1:9"),
                         approval_mode="allow")
    tools.execute("add_note", {"text": "ok"}, {"call_id": "call-1"})
    denied = tools.execute("http_request", {
        "method": "GET", "url": "http://evil.example.test/"}, {"call_id": "call-2"})
    assert denied["error"] == "out_of_scope"
    failed = tools.execute("not_a_tool", {}, {"call_id": "call-3"})
    assert failed["error"] == "unknown_tool"
    results = [json.loads(row[0]) for row in store._db.execute(
        "SELECT payload_json FROM events WHERE event_type='hunt.tool_result' ORDER BY seq")]
    by_call = {item.get("call_id"): item for item in results}
    assert by_call["call-1"]["status"] == "completed"
    assert by_call["call-2"]["status"] == "denied"
    assert by_call["call-3"]["status"] == "failed"
    calls = [json.loads(row[0]) for row in store._db.execute(
        "SELECT payload_json FROM events WHERE event_type='hunt.tool_call' ORDER BY seq")]
    assert [item.get("call_id") for item in calls] == ["call-1", "call-2", "call-3"]
    store.close()
