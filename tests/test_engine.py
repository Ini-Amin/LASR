"""Hermetic tests for the hunt engine: scripted LLM, local HTTP fixture, no network."""
from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import LLMError, OpenAICompatibleProvider, ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor, parse_identify_header


@pytest.fixture()
def target_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            seen.append({"method": self.command, "path": self.path,
                         "headers": dict(self.headers), "body": body.decode()})
            if self.path == "/redirect-out":
                self.send_response(302)
                self.send_header("Location", "http://evil.example.test/steal")
                self.end_headers()
                return
            payload = json.dumps({"ok": True, "path": self.path, "echo": body.decode()}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _reply
        do_POST = _reply

        def log_message(self, *args):  # keep test output clean
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def _engine(tmp_path, provider, target, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues", target=target,
                        workspace=tmp_path / "ws", **overrides)
    return HuntEngine(provider, store, config), store


def test_hunt_loop_executes_http_identifies_and_records_finding(tmp_path, target_server):
    base, seen = target_server
    provider = ScriptedProvider(responses=[
        tool_call_response("http_request",
                           {"method": "GET", "url": base + "/",
                            "headers": {"X-Bug-Bounty": "spoofed-by-model"}}, call_id="c1"),
        tool_call_response("http_request",
                           {"method": "GET", "url": "http://evil.example.test/"}, call_id="c2"),
        tool_call_response("record_finding",
                           {"title": "Reflected marker", "severity": "medium",
                            "evidence": "GET / returned ok=true verbatim",
                            "verification_method": "replayed request, same response",
                            "verified": True,
                            "evidence_sha256": hashlib.sha256(
                                json.dumps({"ok": True, "path": "/",
                                            "echo": ""}).encode()).hexdigest(),
                            "evidence_quote": '"ok": true',
                            "caller_privilege": "anonymous",
                            "upstream_verified": True,
                            "stubbed_components": [],
                            "negative_control_sha256": hashlib.sha256(
                                b"baseline").hexdigest()}, call_id="c3"),
        tool_call_response("record_finding",
                           {"title": "Maybe SQLi", "severity": "high"}, call_id="c4"),
        text_response("Done. One confirmed, one held."),
    ])
    engine, store = _engine(tmp_path, provider, base)
    store.put_evidence(b"baseline", "text/plain")
    summary = engine.run()

    assert summary.status == "finished"
    assert summary.steps == 5 and summary.tool_calls == 4
    assert [f["title"] for f in summary.findings] == ["Reflected marker"]
    assert [f["title"] for f in summary.held_findings] == ["Maybe SQLi"]
    assert summary.input_tokens == 50 and not summary.usage_estimated
    # identification header sent and model spoof overridden
    assert seen[0]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
    # out-of-scope request never left the box and the denial is in the store
    assert all("evil" not in request["path"] for request in seen)
    event_types = [e.event_type for e in store.list_events(limit=100)]
    assert "hunt.scope_denied" in event_types
    assert "hunt.started" in event_types and event_types[-1] == "hunt.summary"
    assert event_types.count("hunt.tool_call") == 4
    assert event_types.count("hunt.finding") == 2
    assert store.verify_chain() == (True, None)
    # usage went through the existing ledger
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == 5
    store.close()


def test_redirect_out_of_scope_is_blocked(tmp_path, target_server):
    base, seen = target_server
    provider = ScriptedProvider(responses=[
        tool_call_response("http_request", {"method": "GET", "url": base + "/redirect-out"}),
        text_response("redirect blocked"),
    ])
    engine, store = _engine(tmp_path, provider, base)
    summary = engine.run()
    assert summary.status == "finished"
    denials = [e for e in store.list_events(limit=100) if e.event_type == "hunt.scope_denied"]
    assert denials and denials[0].payload["error"] == "out_of_scope_redirect"
    store.close()


def test_budget_stop_on_max_steps(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": f"fact {i}"}, call_id=f"c{i}")
        for i in range(10)])
    engine, store = _engine(tmp_path, provider, base, max_steps=3)
    summary = engine.run()
    assert summary.status == "budget_steps"
    assert summary.steps == 3 and summary.notes == 3
    store.close()


def test_budget_stop_on_tool_calls(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "x"}, call_id="c1"),
        tool_call_response("add_note", {"text": "y"}, call_id="c2"),
        text_response("never reached"),
    ])
    engine, store = _engine(tmp_path, provider, base, max_tool_calls=1)
    summary = engine.run()
    assert summary.status == "budget_tool_calls" and summary.tool_calls == 1
    store.close()


def test_shell_tool_runs_bounded_and_files_confined(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[
        tool_call_response("shell", {"command": "echo hello-from-shell && pwd"}, call_id="c1"),
        tool_call_response("write_file", {"path": "notes/a.txt", "content": "evidence"}, call_id="c2"),
        tool_call_response("read_file", {"path": "../escape.txt"}, call_id="c3"),
        text_response("done"),
    ])
    engine, store = _engine(tmp_path, provider, base, ttda_enabled=False)
    summary = engine.run()
    assert summary.status == "finished"
    results = [e.payload["result"] for e in store.list_events(limit=100)
               if e.event_type == "hunt.tool_result"]
    assert "hello-from-shell" in results[0]["stdout"]
    assert results[0]["exit_code"] == 0 and results[0]["evidence_sha256"]
    assert results[1]["byte_length"] == len("evidence")
    assert results[2]["error"] == "tool_error"  # workspace escape refused
    assert (tmp_path / "ws" / "notes" / "a.txt").read_text() == "evidence"
    store.close()


def test_shell_timeout_is_bounded(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="t", workspace=tmp_path / "ws",
                         scope=HuntScope.build("https://example.test"),
                         approver=lambda _req: True)
    result = tools.execute("shell", {"command": "sleep 5", "timeout": 1})
    assert result["timed_out"] is True and result["exit_code"] is None
    store.close()


def test_scope_wildcards_and_identify_parsing():
    scope = HuntScope.build("https://app.example.test", ["*.api.example.test", "other.test, third.test"])
    assert scope.allows("app.example.test")
    assert scope.allows("v1.api.example.test")
    assert not scope.allows("api.example.test")
    assert not scope.allows("evil.test")
    assert parse_identify_header("X-Bug-Bounty: Ini-Amin") == ("X-Bug-Bounty", "Ini-Amin")
    with pytest.raises(ValueError):
        parse_identify_header("no-colon-here")
    with pytest.raises(ValueError):
        HuntScope.build(None, [])


def _ok_payload(content="hi"):
    return json.dumps({"model": "m", "choices": [{"message": {"content": content},
                       "finish_reason": "stop"}],
                       "usage": {"prompt_tokens": 7, "completion_tokens": 3}}).encode()


def test_provider_reasoning_effort_from_env_and_param(monkeypatch):
    bodies = []

    def transport(url, headers, body, timeout):
        bodies.append(json.loads(body))
        return 200, {}, _ok_payload()

    monkeypatch.setenv("LASR_LLM_REASONING_EFFORT", "max")
    provider = OpenAICompatibleProvider(model="m", transport=transport)
    provider.chat([{"role": "user", "content": "hi"}])
    assert bodies[-1]["reasoning"] == {"effort": "max"}

    # Explicit empty string disables even when env is set.
    provider = OpenAICompatibleProvider(model="m", transport=transport,
                                        reasoning_effort="")
    provider.chat([{"role": "user", "content": "hi"}])
    assert "reasoning" not in bodies[-1]

    monkeypatch.delenv("LASR_LLM_REASONING_EFFORT")
    provider = OpenAICompatibleProvider(model="m", transport=transport)
    provider.chat([{"role": "user", "content": "hi"}])
    assert "reasoning" not in bodies[-1]


def test_provider_requests_non_streaming_json():
    bodies = []

    def transport(url, headers, body, timeout):
        bodies.append(json.loads(body))
        return 200, {}, _ok_payload()

    provider = OpenAICompatibleProvider(model="m", transport=transport)
    provider.chat([{"role": "user", "content": "hi"}])
    assert bodies[-1]["stream"] is False


def test_provider_sends_explicit_user_agent_header():
    seen = []

    def transport(url, headers, body, timeout):
        seen.append(dict(headers))
        return 200, {}, _ok_payload()

    provider = OpenAICompatibleProvider(model="m", transport=transport,
                                        extra_headers={"X-Test": "1"})
    provider.chat([{"role": "user", "content": "hi"}])
    assert seen[-1]["User-Agent"].startswith("lasr-runtime/")
    assert seen[-1]["X-Test"] == "1"


def test_provider_retries_429_honoring_retry_after():
    attempts, sleeps = [], []

    def transport(url, headers, body, timeout):
        attempts.append(url)
        if len(attempts) < 3:
            return 429, {"Retry-After": "2"}, b'{"error":"slow down"}'
        return 200, {}, _ok_payload()

    provider = OpenAICompatibleProvider(model="m", base_url="https://llm.test/v1",
                                        api_key="k", transport=transport, sleep=sleeps.append)
    response = provider.chat([{"role": "user", "content": "hi"}])
    assert response.content == "hi" and response.input_tokens == 7
    assert len(attempts) == 3 and sleeps == [2.0, 2.0]
    assert attempts[0] == "https://llm.test/v1/chat/completions"


def test_provider_does_not_retry_400_and_estimates_usage():
    calls = []

    def bad_transport(url, headers, body, timeout):
        calls.append(1)
        return 400, {}, b'{"error":"bad model"}'

    provider = OpenAICompatibleProvider(model="m", transport=bad_transport,
                                        sleep=lambda s: None)
    with pytest.raises(LLMError) as excinfo:
        provider.chat([{"role": "user", "content": "hi"}])
    assert excinfo.value.status == 400 and len(calls) == 1

    def no_usage_transport(url, headers, body, timeout):
        payload = {"choices": [{"message": {"content": "hello world",
                                            "tool_calls": [{"id": "x", "type": "function",
                                                            "function": {"name": "shell",
                                                                         "arguments": '{"command": "id"}'}}]},
                                "finish_reason": "tool_calls"}]}
        return 200, {}, json.dumps(payload).encode()

    provider = OpenAICompatibleProvider(model="m", transport=no_usage_transport)
    response = provider.chat([{"role": "user", "content": "run id"}])
    assert response.usage_estimated and response.input_tokens > 0
    assert response.tool_calls[0].name == "shell"
    assert response.tool_calls[0].arguments == {"command": "id"}


def test_context_compaction_bounds_history(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[text_response("ok")])
    engine, store = _engine(tmp_path, provider, base, context_char_budget=2000)
    messages = [{"role": "system", "content": "sys"}, {"role": "user", "content": "goal"}]
    for i in range(30):
        messages.append({"role": "assistant", "content": None,
                         "tool_calls": [{"id": f"c{i}", "type": "function",
                                         "function": {"name": "shell", "arguments": "{}"}}]})
        messages.append({"role": "tool", "tool_call_id": f"c{i}", "content": "x" * 500})
    compacted = engine._compact(messages)
    assert compacted[0]["role"] == "system" and compacted[1]["content"] == "goal"
    assert sum(len(json.dumps(m)) for m in compacted) <= 2600
    assert any("context compacted" in str(m.get("content")) for m in compacted)
    store.close()


def test_engine_llm_call_event_records_prompt_composition(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[text_response("done")], model="m")
    engine, store = _engine(tmp_path, provider, base)
    engine.run()
    call = next(e.payload for e in store.list_events(limit=100)
                if e.event_type == "hunt.llm_call")
    for key in ("system_chars", "user_chars", "assistant_chars",
                "tool_chars", "schema_chars", "total_chars"):
        assert key in call, call
    assert call["system_chars"] > 0
    assert call["schema_chars"] > 0
    store.close()


def test_shell_timeout_kills_process_group_and_keeps_partial(tmp_path):
    # Regression: worker script driving an interactive binary deadlocked
    # on p.stdout.read(); killing only the shell left the child holding
    # the stdout pipe and communicate blocked past the timeout.
    import time as _time
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="t", workspace=tmp_path / "ws",
                         scope=HuntScope.build("https://example.test"),
                         approver=lambda _req: True)
    started = _time.monotonic()
    result = tools.execute("shell", {
        "command": "python3 -c \"import subprocess,time; "
                   "p=subprocess.Popen(['sleep','30']); "
                   "print('partial-line', flush=True); time.sleep(30)\"",
        "timeout": 1})
    elapsed = _time.monotonic() - started
    assert result["timed_out"] is True and result["status"] == "timeout"
    assert result["exit_code"] is None
    assert "partial-line" in result["stdout"]
    assert elapsed < 8, elapsed
    assert result["evidence_sha256"]
    store.close()


def test_shell_stdin_closed_and_normal_command_unaffected(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="t", workspace=tmp_path / "ws",
                         scope=HuntScope.build("https://example.test"),
                         approver=lambda _req: True)
    interactive = tools.execute("shell", {
        "command": "python3 -c \"import sys; print(repr(sys.stdin.read()))\"",
        "timeout": 5})
    assert interactive["exit_code"] == 0 and "''" in interactive["stdout"]
    normal = tools.execute("shell", {"command": "python3 -c \"import sys; print('ok'); print('err', file=sys.stderr)\""})
    assert normal["exit_code"] == 0 and normal["timed_out"] is False
    assert normal["status"] == "ok" and normal["timeout_seconds"] == 120
    assert "ok" in normal["stdout"] and "err" in normal["stderr"]
    store.close()
