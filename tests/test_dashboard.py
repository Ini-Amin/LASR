"""Hermetic tests for the loopback dashboard, approvals, and steering."""
from __future__ import annotations

import http.client
import json
import os
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from lasr.dashboard import (ApprovalQueue, ControlPlane, DashboardServer,
                            SteeringController, SteeringQueue, build_snapshot,
                            control_dir_for, select_run_id)
from lasr.engine import HuntConfig
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor

def _wait_until(predicate, timeout=5.0, interval=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("condition not met before timeout")

# The dashboard is loopback-only; never let an operator HTTP proxy intercept
# these requests (IPv6 loopback bypass lists are not portable).
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get_json(url):
    with _LOOPBACK_OPENER.open(url, timeout=5) as response:
        return response.status, json.loads(response.read().decode("utf-8"))

def _post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with _LOOPBACK_OPENER.open(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))

def _events(store, event_type):
    return [event for event in store.list_events(limit=1_000_000)
            if event.event_type == event_type]

# -- approval queue ----------------------------------------------------------

def test_approval_queue_roundtrip_permissions_and_fail_closed(tmp_path):
    control = ControlPlane(tmp_path / "lasr.db")
    queue = control.approvals
    record = queue.request({"request_id": "req-1", "tool": "write_file",
                            "risk_level": "medium",
                            "arguments": {"path": "a.txt"}})
    assert record["request_id"] == "req-1"
    assert [item["request_id"] for item in queue.pending()] == ["req-1"]
    assert queue.wait("req-1", 0.02) is None
    decision = queue.decide("req-1", True, reason="operator ok", by="tester")
    assert decision["approved"] is True and decision["by"] == "tester"
    assert queue.pending() == []
    assert queue.wait("req-1", 0.5) is True
    # Decisions are idempotent; the first decision wins.
    again = queue.decide("req-1", False, reason="ignored")
    assert again["approved"] is True
    with pytest.raises(KeyError):
        queue.decide("missing", True)
    with pytest.raises(ValueError):
        queue.decide("", True)
    assert stat.S_IMODE(control.dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((control.dir / "approvals").stat().st_mode) == 0o700
    assert stat.S_IMODE((queue.pending_dir / "req-1.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((queue.decisions_dir / "req-1.json").stat().st_mode) == 0o600

def test_approval_queue_approver_callback_waits_and_times_out(tmp_path):
    queue = ApprovalQueue(tmp_path / "control")

    def decide_later():
        pending = _wait_until(queue.pending)
        queue.decide(pending[0]["request_id"], True, reason="approved in test")

    thread = threading.Thread(target=decide_later, daemon=True)
    thread.start()
    assert queue.approver({"request_id": "req-2", "timeout_seconds": 3.0}) is True
    thread.join(timeout=2.0)
    assert queue.pending() == []

    started = time.monotonic()
    assert queue.approver({"request_id": "req-3", "timeout_seconds": 0.05}) is False
    assert time.monotonic() - started < 2.0
    assert queue.pending() == []

# -- steering queue and controller ------------------------------------------

def test_steering_queue_validates_and_consumes(tmp_path):
    queue = SteeringQueue(tmp_path / "control")
    with pytest.raises(ValueError):
        queue.submit("dance")
    with pytest.raises(ValueError):
        queue.submit("message", "   ")
    first = queue.submit("message", "focus on /login", by="tester")
    second = queue.submit("pause")
    pending = queue.pending()
    assert [item["command"] for item in pending] == ["message", "pause"]
    assert pending[0]["text"] == "focus on /login"
    consumed = queue.consume()
    assert [item["id"] for item in consumed] == [first["id"], second["id"]]
    assert queue.pending() == []
    assert len(list(queue.processed_dir.glob("*.json"))) == 2
    assert stat.S_IMODE(queue.root.stat().st_mode) == 0o700
    assert stat.S_IMODE(queue.queue_dir.stat().st_mode) == 0o700

def test_steering_controller_applies_pause_resume_stop_and_messages(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    control = ControlPlane(store.path)
    controller = SteeringController(control, store, "run-steer")
    control.steering.submit("message", "check the login form")
    control.steering.submit("pause")
    applied = controller.poll()
    assert [item["command"] for item in applied] == ["message", "pause"]
    assert controller.paused is True
    assert controller.messages()[0]["text"] == "check the login form"
    assert controller.wait_if_paused(deadline=time.monotonic() + 0.05) == "timeout"
    assert len(_events(store, "hunt.steer_applied")) == 2
    state_events = _events(store, "hunt.steer_state")
    assert state_events[-1].payload["paused"] is True
    assert state_events[-1].payload["run_id"] == "run-steer"

    control.steering.submit("resume")
    controller.poll()
    assert controller.paused is False
    assert controller.wait_if_paused(deadline=time.monotonic() + 1.0) == "resumed"
    assert _events(store, "hunt.steer_state")[-1].payload["paused"] is False

    control.steering.submit("stop")
    controller.poll()
    assert controller.stop_requested is True
    assert controller.wait_if_paused(deadline=time.monotonic() + 1.0) == "stop"
    # Polling again with an empty queue does not duplicate events.
    before = len(store.list_events(limit=1000))
    assert controller.poll() == []
    assert len(store.list_events(limit=1000)) == before
    store.close()

# -- ledger snapshot ---------------------------------------------------------

def test_build_snapshot_from_ledger_and_control_queues(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {
        "run_id": "run-1", "goal": "find issues", "target": "http://127.0.0.1:9",
        "scope": ["127.0.0.1"], "mode": "team", "planner_model": "p",
        "worker_model": "w", "workspace": str(tmp_path / "ws")})
    store.append("hunt.intent_created", {
        "run_id": "run-1", "id": "i1", "title": "Recon root",
        "instruction": "GET /", "reason": "map surface", "skill": "api-recon",
        "specialist": "recon"})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f1", "title": "Reflected marker",
        "severity": "medium", "status": "confirmed", "description": "x",
        "evidence": "body", "verification_method": "curl", "verified": True,
        "intent_id": "i1", "evidence_sha256": "a" * 64,
        "evidence_quote": "marker", "role": "worker"})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f2", "title": "Held claim",
        "severity": "low", "status": "held", "description": "y",
        "evidence": "", "verification_method": "", "verified": False,
        "held_reason": "unverified", "role": "worker"})
    store.append("hunt.finding_duplicate", {
        "run_id": "run-1", "id": "f3", "duplicate_of": "f1",
        "title": "Reflected marker", "severity": "medium"})
    store.append("gate.decision", {
        "run_id": "run-1", "tool": "http_request", "disposition": "allow",
        "reason": "gate_allow", "risk_level": "low", "intent_id": "i1",
        "role": "worker"})
    store.append("gate.approval_requested", {
        "run_id": "run-1", "request_id": "req-9", "tool": "write_file",
        "risk_level": "medium", "intent_id": "i1", "role": "worker",
        "timeout_seconds": 30})
    store.append("gate.approval_decision", {
        "run_id": "run-1", "request_id": "req-9", "tool": "write_file",
        "approved": True, "approver": "operator", "reason": "operator_approved"})
    store.append("hunt.scope_denied", {
        "run_id": "run-1", "host": "evil.example", "url": "http://evil.example/",
        "error": "out_of_scope"})
    store.append("hunt.summary", {
        "run_id": "run-1", "status": "finished", "rounds": 2,
        "llm_calls": 4, "tool_calls": 3, "final_message": "done"})
    store.append("hunt.started", {
        "run_id": "run-2", "goal": "later run", "target": "http://127.0.0.1:9",
        "scope": ["127.0.0.1"]})

    control = ControlPlane(store.path)
    control.approvals.request({"request_id": "req-10", "tool": "shell",
                               "risk_level": "high", "arguments": {"command": "echo hi"}})
    control.steering.submit("message", "keep going")
    snapshot = build_snapshot(store, "run-1", control=control)
    assert snapshot["run_id"] == "run-1"
    assert snapshot["status"] == "finished"
    assert snapshot["goal"] == "find issues"
    assert snapshot["counts"]["findings_confirmed"] == 1
    assert snapshot["counts"]["findings_held"] == 1
    assert snapshot["counts"]["duplicate_findings"] == 1
    assert snapshot["counts"]["pending_approvals"] == 1
    assert snapshot["counts"]["pending_steering"] == 1
    findings = {item["id"]: item for item in snapshot["findings"]}
    assert findings["f1"]["status"] == "confirmed"
    assert findings["f1"]["duplicate_count"] == 1
    assert findings["f2"]["status"] == "held"
    assert snapshot["approvals"]["pending"][0]["request_id"] == "req-10"
    assert snapshot["approvals"]["recent"][0]["request_id"] == "req-9"
    assert snapshot["steering"]["pending"][0]["command"] == "message"
    decision_types = [item["event_type"] for item in snapshot["decisions"]]
    assert "gate.decision" in decision_types
    assert "gate.approval_decision" in decision_types
    assert "hunt.scope_denied" in decision_types
    assert snapshot["coverage"]["matrix"]["rows"]
    assert snapshot["graphs"]["asset"]["nodes"]
    assert snapshot["graphs"]["exploration"]["nodes"]
    assert snapshot["recent_events"]
    # Latest run selection when no run id is given.
    assert select_run_id(store.list_events(limit=1000)) == "run-2"
    latest = build_snapshot(store, control=control)
    assert latest["run_id"] == "run-2" and latest["goal"] == "later run"
    store.close()

# -- HTTP server, SSE, and controls -----------------------------------------

def test_dashboard_server_loopback_http_sse_and_controls(tmp_path):
    with pytest.raises(ValueError):
        DashboardServer(tmp_path / "lasr.db", host="0.0.0.0")
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {
        "run_id": "run-http", "goal": "dashboard test",
        "target": "http://127.0.0.1:9", "scope": ["127.0.0.1"]})
    server = DashboardServer(store.path, port=0, poll_interval=0.05,
                             run_id="run-http").start()
    try:
        base = server.base_url
        assert base.startswith("http://127.0.0.1:")
        with urllib.request.urlopen(base + "/", timeout=5) as response:
            html = response.read().decode("utf-8")
            csp = response.headers.get("Content-Security-Policy", "")
            assert response.status == 200
        assert "LASR · Research workspace" in html
        assert "http://" not in html and "https://" not in html
        assert "default-src 'self'" in csp
        assert "connect-src 'self'" in csp
        status, health = _get_json(base + "/api/health")
        assert status == 200 and health["ok"] is True
        status, state = _get_json(base + "/api/state")
        assert status == 200 and state["run_id"] == "run-http"
        status, coverage = _get_json(base + "/api/coverage")
        assert status == 200 and "matrix" in coverage
        status, graph = _get_json(base + "/api/graph")
        assert status == 200 and "asset" in graph and "exploration" in graph
        status, approvals = _get_json(base + "/api/approvals")
        assert status == 200 and approvals["pending"] == []
        status, steering = _get_json(base + "/api/steering")
        assert status == 200 and steering["pending"] == []

        status, queued = _post_json(base + "/api/steer",
                                    {"command": "message", "text": "look at /api"})
        assert status == 200 and queued["queued"] is True
        status, steering = _get_json(base + "/api/steering")
        assert [item["text"] for item in steering["pending"]] == ["look at /api"]
        status, bad = _post_json(base + "/api/steer", {"command": "bogus"})
        assert status == 400 and "error" in bad

        pending = server.control.approvals.request({
            "request_id": "req-http", "tool": "write_file",
            "risk_level": "medium", "arguments": {"path": "a.txt"}})
        status, decided = _post_json(
            base + "/api/approvals/" + pending["request_id"],
            {"approved": True, "reason": "dashboard click"})
        assert status == 200 and decided["decision"]["approved"] is True
        status, approvals = _get_json(base + "/api/approvals")
        assert approvals["pending"] == []

        # Host and Origin must be loopback.
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        conn.request("GET", "/api/health", headers={"Host": "evil.example"})
        response = conn.getresponse()
        assert response.status == 403
        response.read()
        conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        body = json.dumps({"command": "pause"}).encode("utf-8")
        conn.request("POST", "/api/steer", body=body, headers={
            "Content-Type": "application/json",
            "Origin": "http://evil.example"})
        response = conn.getresponse()
        assert response.status == 403
        response.read()
        conn.close()

        # SSE hello, then a live ledger event.
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        conn.request("GET", "/api/events")
        response = conn.getresponse()
        assert response.status == 200
        assert response.getheader("Content-Type", "").startswith("text/event-stream")

        def read_event():
            event_name = ""
            data_lines = []
            while True:
                line = response.readline()
                if not line:
                    return None, None
                text = line.decode("utf-8").rstrip("\r\n")
                if text.startswith("event:"):
                    event_name = text.split(":", 1)[1].strip()
                elif text.startswith("data:"):
                    data_lines.append(text.split(":", 1)[1].strip())
                elif text == "":
                    if event_name or data_lines:
                        return event_name, json.loads("\n".join(data_lines) or "{}")
                    event_name, data_lines = "", []

        name, hello = read_event()
        assert name == "hello" and hello["run_id"] == "run-http"
        store.append("hunt.note", {"run_id": "run-http", "text": "live note"})
        name, payload = read_event()
        assert name == "ledger"
        assert payload["event_type"] == "hunt.note"
        assert payload["payload"]["text"] == "live note"
        conn.close()
    finally:
        server.close()
        store.close()

def test_dashboard_ipv6_loopback_and_close_without_start(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.close()
    idle = DashboardServer(tmp_path / "lasr.db", port=0)
    idle.close()
    try:
        server = DashboardServer(tmp_path / "lasr.db", host="::1", port=0).start()
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    try:
        assert server.base_url.startswith("http://[::1]:")
        status, health = _get_json(server.base_url + "/api/health")
        assert status == 200 and health["ok"] is True
    finally:
        server.close()

# -- gate approval queue integration ----------------------------------------

def test_gate_approval_queue_approve_and_deny(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    control = ControlPlane(store.path)
    tools = ToolExecutor(
        store=store, run_id="run-gate", workspace=tmp_path / "ws",
        scope=HuntScope.build("http://127.0.0.1:9999"),
        approval_mode="ask", approval_timeout=5.0,
        approver=control.approvals.approver)

    result_box = {}

    def call_write():
        result_box["result"] = tools.execute(
            "write_file", {"path": "approved.txt", "content": "hello"})

    thread = threading.Thread(target=call_write, daemon=True)
    thread.start()
    pending = _wait_until(control.approvals.pending)
    request_id = pending[0]["request_id"]
    assert pending[0]["tool"] == "write_file"
    control.approvals.decide(request_id, True, reason="approved by operator")
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert result_box["result"].get("byte_length") == 5
    assert (tmp_path / "ws" / "approved.txt").read_text(encoding="utf-8") == "hello"
    requested = _events(store, "gate.approval_requested")
    decided = _events(store, "gate.approval_decision")
    assert requested[-1].payload["request_id"] == request_id
    assert decided[-1].payload["request_id"] == request_id
    assert decided[-1].payload["approved"] is True
    snapshot = build_snapshot(store, "run-gate", control=control)
    assert snapshot["approvals"]["recent"][-1]["request_id"] == request_id

    # Deny path blocks the tool and leaves no file behind.
    result_box.clear()
    thread = threading.Thread(target=call_write, daemon=True)
    thread.start()
    pending = _wait_until(control.approvals.pending)
    control.approvals.decide(pending[0]["request_id"], False, reason="denied")
    thread.join(timeout=5.0)
    assert not thread.is_alive()
    assert result_box["result"]["error"] == "approval_blocked"
    store.close()

# -- team steering integration ----------------------------------------------

def _team(tmp_path, planner, worker, target, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues", target=target,
                        workspace=tmp_path / "ws", mode="team",
                        reviewer_enabled=False, **overrides)
    return TeamEngine(planner, worker, store, config), store

def test_team_steering_message_reaches_planner_and_stop_halts(tmp_path):
    target = "http://127.0.0.1:9"
    control_dir = tmp_path / "control"
    control = ControlPlane(tmp_path / "lasr.db", control_dir)
    control.steering.submit("message", "focus on the login form")
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Check login", "instruction": "GET /login",
            "reason": "operator asked to focus on login"}, call_id="p1"),
        text_response("queued login check"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "login page answered"}, call_id="w1"),
        text_response("recorded"),
    ], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, target,
                          workers=1, control_dir=control_dir)
    summary = engine.run()
    assert summary.status == "finished"
    assert "focus on the login form" in planner.calls[0]["messages"][1]["content"]
    applied = _events(store, "hunt.steer_applied")
    assert applied and applied[0].payload["command"] == "message"
    assert applied[0].payload["run_id"] == engine.run_id
    store.close()

    # Stop queued before the first round halts without calling the planner.
    stop_dir = tmp_path / "stop-control"
    stop_control = ControlPlane(tmp_path / "stop.db", stop_dir)
    stop_control.steering.submit("stop")
    planner2 = ScriptedProvider(responses=[text_response("should not run")],
                                model="planner-model")
    worker2 = ScriptedProvider(responses=[text_response("should not run")],
                               model="worker-model")
    engine2, store2 = _team(tmp_path / "stop", planner2, worker2, target,
                            workers=1, control_dir=stop_dir,
                            settlement_enabled=False)
    summary2 = engine2.run()
    assert summary2.status == "operator_stopped"
    assert planner2.calls == []
    assert _events(store2, "hunt.steer_applied")[0].payload["command"] == "stop"
    store2.close()

def test_team_steering_pause_then_resume(tmp_path):
    target = "http://127.0.0.1:9"
    control_dir = tmp_path / "control"
    control = ControlPlane(tmp_path / "lasr.db", control_dir)
    control.steering.submit("pause")
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Paused intent", "instruction": "GET /",
            "reason": "verify pause and resume"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "fact"}, call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, target,
                          workers=1, control_dir=control_dir)

    def resume_when_paused():
        def paused_event():
            for event in store.list_events(limit=1000):
                if event.event_type == "hunt.steer_state" \
                        and event.payload.get("paused") is True:
                    return True
            return False

        _wait_until(paused_event, timeout=5.0)
        control.steering.submit("resume")

    thread = threading.Thread(target=resume_when_paused, daemon=True)
    thread.start()
    summary = engine.run()
    thread.join(timeout=5.0)
    assert summary.status == "finished"
    states = [event.payload["paused"] for event in _events(store, "hunt.steer_state")]
    assert states == [True, False]
    store.close()

# -- CLI ---------------------------------------------------------------------

def test_cli_dashboard_help_and_steer_commands(tmp_path):
    db = tmp_path / "lasr.db"
    control_dir = tmp_path / "control"
    env = {**os.environ}
    help_proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "dashboard", "--help"],
        capture_output=True, text=True, env=env)
    assert help_proc.returncode == 0, help_proc.stderr
    assert "--host" in help_proc.stdout and "--port" in help_proc.stdout
    queued = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "steer", "message",
         "check /health", "--db", str(db), "--control-dir", str(control_dir),
         "--json"], capture_output=True, text=True, env=env)
    assert queued.returncode == 0, queued.stderr
    record = json.loads(queued.stdout)
    assert record["command"] == "message" and record["text"] == "check /health"
    pending = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "steer", "pending",
         "--db", str(db), "--control-dir", str(control_dir), "--json"],
        capture_output=True, text=True, env=env)
    assert pending.returncode == 0, pending.stderr
    snapshot = json.loads(pending.stdout)
    assert snapshot["steering"][0]["text"] == "check /health"
    control = ControlPlane(db, control_dir)
    control.approvals.request({"request_id": "req-cli", "tool": "shell",
                               "risk_level": "high"})
    approved = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "steer", "approve", "req-cli",
         "--reason", "cli ok", "--db", str(db), "--control-dir", str(control_dir),
         "--json"], capture_output=True, text=True, env=env)
    assert approved.returncode == 0, approved.stderr
    decision = json.loads(approved.stdout)
    assert decision["approved"] is True and decision["reason"] == "cli ok"
    missing = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "steer", "deny", "nope",
         "--db", str(db), "--control-dir", str(control_dir)],
        capture_output=True, text=True, env=env)
    assert missing.returncode == 2
    assert control_dir_for(db) == Path(str(db) + ".control")

