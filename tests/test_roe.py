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
