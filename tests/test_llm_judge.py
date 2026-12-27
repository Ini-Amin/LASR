import json

import pytest

from lasr.engine import HuntConfig
from lasr.gate import ApprovalGate
from lasr.llm_judge import (LLMJudgeApprover, parse_judge_reply,
                            render_judge_prompt, resolve_approval_approver)
from lasr.llm import ScriptedProvider, text_response
from lasr.store import EventStore


class _Provider:
    model = "judge-model"

    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    def chat(self, messages, tools):
        self.calls.append((messages, tools))
        return text_response(self.reply)


def test_parse_judge_reply_strict_and_fail_closed():
    assert parse_judge_reply('{"approve": true, "reason": "ok"}') == (True, "ok")
    assert parse_judge_reply('```json\n{"approve": false, "reason": "risky"}\n```') == (
        False, "risky")
    for bad in ("", "not json", '{"approve": "true"}', '{"reason": "no bool"}', "[]"):
        assert parse_judge_reply(bad)[0] is None
    secret = "Bearer sk-" + "x" * 24
    assert secret not in parse_judge_reply(
        json.dumps({"approve": True, "reason": f"reason {secret}"}))[1]


def test_judge_approver_approves_denies_and_fails_closed(tmp_path):
    store = EventStore(tmp_path / "judge.db")
    try:
        payload = {"run_id": "j1", "request_id": "r1",
                   "tool": "http_request", "risk_level": "medium",
                   "arguments": {"url": "http://example.test/post"}}
        provider = _Provider('{"approve": true, "reason": "in scope"}')
        judge = LLMJudgeApprover(provider, store=store, run_id="j1")
        assert judge(payload) is True
        assert provider.calls[0][1] == []
        deny = LLMJudgeApprover(_Provider('{"approve": false, "reason": "mutating"}'),
                                store=store, run_id="j1")
        assert deny(payload) is False
        assert LLMJudgeApprover(_Provider("garbage"), store=store,
                                run_id="j1")(payload) is False
        assert LLMJudgeApprover(_Provider('{"approve": true}'),
                                store=store, run_id="j1")(
            {**payload, "arguments": {"secret_key": "abcdef123456"}}) is True
        events = [e.event_type for e in store.list_events(limit=20)]
        assert events.count("gate.llm_judge_decision") == 4
    finally:
        store.close()


def test_judge_inside_approval_gate_fail_closed_on_error(tmp_path):
    store = EventStore(tmp_path / "gate.db")
    try:
        gate = ApprovalGate(mode="ask", timeout=5,
                            approver=LLMJudgeApprover(
                                _Provider("broken"), store=store, run_id="g1"),
                            store=store, run_id="g1")
        allowed, reason, disposition = gate.request(
            "http_request", {"url": "http://example.test"}, "medium", {})
        assert not allowed and disposition == "deny"
    finally:
        store.close()


def test_approval_judge_config_and_resolver(monkeypatch, tmp_path):
    monkeypatch.delenv("LASR_APPROVAL_JUDGE", raising=False)
    assert HuntConfig(goal="g").approval_judge is False
    monkeypatch.setenv("LASR_APPROVAL_JUDGE", "on")
    assert HuntConfig(goal="g").approval_judge is True
    from lasr.dashboard import ControlPlane
    control = ControlPlane(tmp_path / "e.db", tmp_path / "control")
    config = HuntConfig(goal="g", approval_judge=True)
    assert isinstance(resolve_approval_approver(
        config, control, _Provider('{"approve": true}')), LLMJudgeApprover)
    # Missing judge provider fails closed.
    assert resolve_approval_approver(config, control, None)({}) is False
