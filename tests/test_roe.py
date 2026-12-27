"""Rules of Engagement contract and gate integration."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from lasr.roe import RoE
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


def _roe_data(**overrides):
    data = {
        "schema_version": 1,
        "engagement_id": "eng-1",
        "authorized_by": "owner",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": "2027-01-01T00:00:00Z",
        "allowed_hosts": ["127.0.0.1", "*.lab.test"],
        "allowed_methods": ["GET", "HEAD"],
        "allowed_path_prefixes": ["/api"],
        "allowed_tools": ["http_request", "browser", "add_note"],
        "denied_tools": [],
        "approval_required_tools": ["browser"],
    }
    data.update(overrides)
    return data


def _write_roe(tmp_path, **overrides):
    path = tmp_path / "roe.json"
    path.write_text(json.dumps(_roe_data(**overrides)), encoding="utf-8")
    return path


def test_roe_load_fails_closed_on_missing_or_ambiguous_contract(tmp_path):
    for field in ("allowed_hosts", "allowed_methods", "allowed_path_prefixes",
                  "allowed_tools", "valid_until"):
        data = _roe_data()
        del data[field]
        path = tmp_path / f"missing-{field}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(ValueError, match=field):
            RoE.load(path)
    with pytest.raises(ValueError, match="schema"):
        RoE.load(_write_roe(tmp_path, schema_version=2))
    with pytest.raises(ValueError, match="wildcard"):
        RoE.load(_write_roe(tmp_path, allowed_hosts=["*"]))
    with pytest.raises(ValueError, match="overlap"):
        RoE.load(_write_roe(tmp_path, allowed_tools=["http_request", "shell"],
                            denied_tools=["http_request"]))
    with pytest.raises(ValueError, match="valid_until"):
        RoE.load(_write_roe(tmp_path,
                            valid_from="2027-01-01T00:00:00Z",
                            valid_until="2026-01-01T00:00:00Z"))


def test_roe_optional_weekday_and_time_window(tmp_path):
    roe = RoE(_roe_data(
        allowed_weekdays=["Monday", "wed"],
        allowed_time_windows=["09:00-17:00", "22:00-02:00"]))
    args = {"url": "http://127.0.0.1/api/x", "method": "GET"}
    monday_10 = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
    assert roe.evaluate("http_request", args, now=monday_10).allowed is True
    assert roe.evaluate(
        "http_request", args,
        now=datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
    ).reason == "time 18:00 UTC is outside RoE allowed_time_windows"
    assert roe.evaluate(
        "http_request", args,
        now=datetime(2026, 6, 2, 1, 0, tzinfo=timezone.utc)
    ).reason == "weekday tue is outside RoE allowed_weekdays"
    # Overnight windows wrap past midnight.
    wed_01 = datetime(2026, 6, 3, 1, 0, tzinfo=timezone.utc)
    assert roe.evaluate("http_request", args, now=wed_01).allowed is True
    assert roe.evaluate(
        "http_request", args,
        now=datetime(2026, 6, 3, 2, 0, tzinfo=timezone.utc)
    ).allowed is False

    exported = roe.to_dict()
    assert exported["allowed_weekdays"] == ["mon", "wed"]
    assert exported["allowed_time_windows"] == ["09:00-17:00", "22:00-02:00"]
    assert RoE(exported).evaluate("http_request", args,
                                   now=monday_10).allowed is True
    # Omitting both fields keeps the old 24/7 behavior.
    plain = RoE(_roe_data())
    assert plain.evaluate("http_request", args,
                           now=datetime(2026, 6, 1, 3, 0,
                                        tzinfo=timezone.utc)).allowed is True
    assert plain.allowed_weekdays == ()
    assert plain.allowed_time_windows == ()
    plain_dict = plain.to_dict()
    assert "allowed_weekdays" not in plain_dict
    assert "allowed_time_windows" not in plain_dict
    assert RoE(plain_dict).allowed_time_windows == ()

    with pytest.raises(ValueError, match="allowed_time_windows"):
        RoE(_roe_data(allowed_time_windows=["24:00-01:00"]))
    with pytest.raises(ValueError, match="start and end must differ"):
        RoE(_roe_data(allowed_time_windows=["09:00-09:00"]))
    with pytest.raises(ValueError, match="allowed_weekdays"):
        RoE(_roe_data(allowed_weekdays=["funday"]))
    with pytest.raises(ValueError, match="allowed_weekdays"):
        RoE(_roe_data(allowed_weekdays=[]))


def test_roe_evaluates_tool_host_method_path_window_and_approval(tmp_path):
    roe = RoE.load(_write_roe(tmp_path))
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    ok = roe.evaluate("http_request", {
        "method": "GET", "url": "http://127.0.0.1:8080/api/health"}, now=now)
    assert ok.allowed and not ok.requires_approval
    wildcard = roe.evaluate("http_request", {
        "method": "GET", "url": "https://a.lab.test/api/x"}, now=now)
    assert wildcard.allowed

    cases = [
        ("http_request", {"method": "GET", "url": "https://lab.test/api/x"}, "host"),
        ("http_request", {"method": "POST", "url": "http://127.0.0.1/api/x"}, "method"),
        ("http_request", {"method": "GET", "url": "http://127.0.0.1/admin"}, "path"),
        ("http_request", {"method": "GET",
                          "url": "http://127.0.0.1/api/%2e%2e/admin"}, "path"),
    ]
    for tool, args, expected in cases:
        decision = roe.evaluate(tool, args, now=now)
        assert not decision.allowed, (tool, args)
        assert expected in decision.reason

    browser = roe.evaluate("browser", {
        "action": "goto", "url": "http://127.0.0.1/api/x"}, now=now)
    assert browser.allowed and browser.requires_approval
    assert "approval" in browser.reason

    expired = roe.evaluate("http_request", {
        "method": "GET", "url": "http://127.0.0.1/api/x"},
        now=datetime(2028, 1, 1, tzinfo=timezone.utc))
    assert not expired.allowed and "expired" in expired.reason

    denied = RoE.load(_write_roe(tmp_path, denied_tools=["shell"]))
    decision = denied.evaluate("shell", {"command": "echo ok"}, now=now)
    assert not decision.allowed and "denied" in decision.reason


def test_tool_executor_enforces_roe_denial_and_forced_approval(tmp_path):
    roe = RoE.load(_write_roe(tmp_path, denied_tools=["shell"]))
    store = EventStore(tmp_path / "lasr.db")
    try:
        tools = ToolExecutor(
            store=store, run_id="roe-denied", workspace=tmp_path / "ws",
            scope=HuntScope.build("http://127.0.0.1:8080/api/"),
            roe=roe)
        note = tools.execute("add_note", {"text": "allowed fact"})
        assert "error" not in note
        denied = tools.execute("shell", {"command": "echo hi"})
        assert denied["error"] == "roe_denied"
        assert "denied" in denied["reason"]
    finally:
        store.close()

    approvals: list[str] = []

    def approver(request):
        approvals.append(str(request["tool"]))
        return True

    roe_approval = RoE.load(_write_roe(
        tmp_path,
        allowed_tools=["http_request", "browser", "add_note", "shell"],
        denied_tools=[], approval_required_tools=["shell"]))
    store2 = EventStore(tmp_path / "lasr2.db")
    try:
        tools2 = ToolExecutor(
            store=store2, run_id="roe-approval", workspace=tmp_path / "ws2",
            scope=HuntScope.build("http://127.0.0.1:8080/api/"),
            roe=roe_approval, approval_mode="allow", approver=approver)
        result = tools2.execute("shell", {"command": "echo approved"})
        assert approvals == ["shell"]
        assert "approved" in json.dumps(result)
        # Without an approver the forced approval fails closed even in allow mode.
        tools3 = ToolExecutor(
            store=store2, run_id="roe-no-approver", workspace=tmp_path / "ws3",
            scope=HuntScope.build("http://127.0.0.1:8080/api/"),
            roe=roe_approval, approval_mode="allow")
        blocked = tools3.execute("shell", {"command": "echo should-block"})
        assert blocked["error"] == "approval_blocked"
    finally:
        store2.close()


def test_cli_hunt_roe_e2e_forced_approval_and_tool_denial(
        tmp_path, monkeypatch, capsys):
    import sys
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from types import SimpleNamespace

    from lasr import cli
    from lasr.dashboard import ApprovalQueue
    from lasr.llm import ScriptedProvider, text_response, tool_call_response

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        roe_path = tmp_path / "roe.json"
        roe_path.write_text(json.dumps(_roe_data(
            valid_from="2020-01-01T00:00:00Z",
            valid_until="2030-01-01T00:00:00Z",
            allowed_hosts=["127.0.0.1"],
            allowed_methods=["GET", "POST"],
            allowed_path_prefixes=["/", "/api"],
            allowed_tools=["http_request", "add_note", "shell"],
            denied_tools=["write_file"],
            approval_required_tools=["shell"],
        )), encoding="utf-8")
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "RoE enforcement",
                "instruction": "run the approved shell call and try a denied write",
                "reason": "end-to-end RoE check",
            }, call_id="p1"),
            text_response("queued"),
            tool_call_response("conclude", {"summary": "RoE behavior verified"},
                               call_id="p2"),
        ], model="planner-model")
        worker = ScriptedProvider(responses=[
            tool_call_response("shell", {"command": "echo roe-approved"},
                               call_id="w1"),
            tool_call_response("write_file", {
                "path": "denied.txt", "content": "nope"}, call_id="w2"),
            tool_call_response("add_note", {
                "text": "shell approved and write_file denied"}, call_id="w3"),
            text_response("done"),
        ], model="worker-model")

        def spec(model):
            return SimpleNamespace(model=model, base_url=base + "/v1",
                                   api_key="", reasoning_effort="")

        monkeypatch.setattr(cli, "resolve_hunt_providers",
                            lambda args: (spec("planner-model"),
                                          spec("worker-model")))
        monkeypatch.setattr(cli, "resolve_reviewer_provider",
                            lambda args, worker_spec: spec("reviewer-model"))
        monkeypatch.setattr(cli, "resolve_fallback_provider", lambda args: None)

        def provider_from_spec(resolved, timeout):
            return planner if resolved.model == "planner-model" else worker

        monkeypatch.setattr(cli, "_provider_from_spec", provider_from_spec)

        control_dir = tmp_path / "control"
        approvals = ApprovalQueue(control_dir)
        seen_requests: list[str] = []
        stop = threading.Event()

        def approve_pending():
            while not stop.is_set():
                for item in approvals.pending():
                    seen_requests.append(str(item.get("tool")))
                    approvals.decide(item["request_id"], True, reason="e2e")
                time.sleep(0.02)

        watcher = threading.Thread(target=approve_pending, daemon=True)
        watcher.start()
        db_path = tmp_path / "hunt.db"
        try:
            monkeypatch.setattr(sys, "argv", [
                "lasr", "hunt", "--db", str(db_path),
                "--workspace", str(tmp_path / "ws"), "--target", base,
                "--goal", "verify RoE from CLI", "--roe", str(roe_path),
                "--control-dir", str(control_dir),
                "--approval-mode", "allow", "--approval-timeout", "5",
                "--workers", "1", "--max-rounds", "2", "--no-reviewer",
                "--no-ttda", "--timeout", "30"])
            cli.main()
            out = capsys.readouterr().out
        finally:
            stop.set()
            watcher.join(timeout=2)
        assert json.loads(out)["status"] == "finished"
        assert seen_requests == ["shell"]
        store = EventStore(db_path)
        try:
            events = []
            for row in store._db.execute(
                    "SELECT event_type, payload_json FROM events ORDER BY seq"):
                events.append((row[0], json.loads(row[1])))
            gate_events = [payload for kind, payload in events
                           if kind == "gate.decision"]
            shell_decision = next(item for item in gate_events
                                  if item["tool"] == "shell")
            assert shell_decision["disposition"] in {"allow", "restrict"}
            assert any(signal["signal"] == "roe_approval_required"
                       for signal in shell_decision["signals"])
            write_decision = next(item for item in gate_events
                                  if item["tool"] == "write_file")
            assert write_decision["disposition"] == "deny"
            assert any(signal["signal"] == "roe_denied"
                       for signal in write_decision["signals"])
            approval_requests = [payload for kind, payload in events
                                 if kind == "gate.approval_requested"]
            assert [item["tool"] for item in approval_requests] == ["shell"]
            assert approval_requests[0]["mode"] == "roe_required"
            decisions = [payload for kind, payload in events
                         if kind == "gate.approval_decision"]
            assert any(item["approved"] is True and item["tool"] == "shell"
                       for item in decisions)
            tool_results = [payload for kind, payload in events
                            if kind == "hunt.tool_result"]
            assert any("roe-approved" in json.dumps(item)
                       for item in tool_results)
            assert any("roe_denied" in json.dumps(item)
                       for item in tool_results)
        finally:
            store.close()
    finally:
        server.shutdown()
        server.server_close()
