"""Hermetic tests for operator policy gate, auth/WAF canary, rabbit-hole cap."""
from __future__ import annotations

import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.browser import BrowserTool
from lasr.engine import HuntConfig
from lasr.identities import IdentityJar
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.policy import PolicyGate
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor
from test_team import FakeBrowserBackend


class _Lab:
    def __init__(self):
        self.seen: list[str] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.seen.append(self.path)
                if self.path == "/401":
                    self._reply(401, b"unauthorized")
                elif self.path == "/login-redirect":
                    self.send_response(302)
                    self.send_header("Location", "/login?next=/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/429":
                    self._reply(429, b"slow down")
                elif self.path == "/waf":
                    self._reply(403, b"Attention Required! Cloudflare captcha")
                elif self.path == "/teapot":
                    self._reply(418, b"teapot challenge")
                else:
                    self._reply(200, b"ok")

            def _reply(self, status, payload):
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _identities(tmp_path):
    path = tmp_path / "identities.json"
    path.write_text(json.dumps({"identities": {
        "alice": {"headers": {"Authorization": "Bearer alice-token-12345"}},
    }}), encoding="utf-8")
    return IdentityJar.load(path, jar_path=tmp_path / "jars.json")


def _policy(tmp_path, data):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, 0o644)
    return PolicyGate.load(path)


def _tools(tmp_path, target, *, policy=None, identities=None):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="policy", workspace=tmp_path / "ws",
                         scope=HuntScope.build(target), policy=policy,
                         identities=identities)
    return tools, store


def test_policy_gate_operator_rules_and_counters(tmp_path):
    lab = _Lab()
    try:
        policy = _policy(tmp_path, {
            "http": {
                "allow_methods": ["GET", "POST"],
                "deny_methods": ["DELETE"],
                "allow_paths": ["/api/*"],
                "deny_paths": ["/api/logout"],
                "max_requests_per_path": 2,
                "require_identity": True,
            },
            "tools": {"deny": ["shell"]},
        })
        assert stat.S_IMODE((tmp_path / "policy.json").stat().st_mode) == 0o600
        jar = _identities(tmp_path)
        tools, store = _tools(tmp_path, lab.base, policy=policy, identities=jar)

        ok = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/ok",
            "identity": "alice"}, {"role": "worker"})
        assert ok["status"] == 200, ok
        second = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/ok",
            "identity": "alice"}, {"role": "worker"})
        assert second["status"] == 200, second
        capped = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/ok",
            "identity": "alice"}, {"role": "worker"})
        assert capped["error"] == "policy_denied", capped
        assert "max_requests_per_path" in capped["message"]

        no_identity = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/other"},
            {"role": "worker"})
        assert no_identity["error"] == "policy_denied"
        assert "identity" in no_identity["message"]

        denied_method = tools.execute("http_request", {
            "method": "DELETE", "url": lab.base + "/api/ok",
            "identity": "alice"}, {"role": "worker"})
        assert denied_method["error"] == "policy_denied"
        assert "DELETE" in denied_method["message"]

        denied_path = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/api/logout",
            "identity": "alice"}, {"role": "worker"})
        assert denied_path["error"] == "policy_denied"
        assert "/api/logout" in denied_path["message"]

        outside_allow = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/other",
            "identity": "alice"}, {"role": "worker"})
        assert outside_allow["error"] == "policy_denied"
        assert "allow list" in outside_allow["message"]

        shell = tools.execute("shell", {"command": "echo hi"}, {"role": "worker"})
        assert shell["error"] == "policy_denied"
        assert "shell" in shell["message"]

        assert policy.stats()["total"] == 2
        reasons = [e.payload.get("reason") for e in store.list_events(limit=300)
                   if e.event_type == "gate.decision"]
        assert reasons.count("policy_denied") >= 6
        store.close()
    finally:
        lab.close()


def test_policy_per_path_counter_is_per_host():
    policy = PolicyGate({"http": {"max_requests_per_path": 1}})
    first = {"method": "GET", "url": "https://a.test/x"}
    assert policy.check("http_request", first)[0]
    policy.record("http_request", first)
    assert not policy.check("http_request", first)[0]
    other_host = {"method": "GET", "url": "https://b.test/x"}
    assert policy.check("http_request", other_host)[0]

def test_policy_gate_defaults_allow_everything_and_total_cap(tmp_path):
    lab = _Lab()
    try:
        jar = _identities(tmp_path)
        default_tools, store = _tools(tmp_path / "default", lab.base,
                                      identities=jar)
        assert default_tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/ok",
            "identity": "alice"}, {"role": "worker"})["status"] == 200
        store.close()

        policy = _policy(tmp_path, {"http": {"max_requests_total": 2,
                                             "max_requests_per_host": 1}})
        tools, store = _tools(tmp_path / "capped", lab.base, policy=policy,
                              identities=jar)
        assert tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/a",
            "identity": "alice"}, {"role": "worker"})["status"] == 200
        per_host = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/b",
            "identity": "alice"}, {"role": "worker"})
        assert per_host["error"] == "policy_denied"
        assert "max_requests_per_host" in per_host["message"]
        store.close()
    finally:
        lab.close()


def test_canary_detects_auth_and_waf_responses(tmp_path):
    lab = _Lab()
    try:
        policy = _policy(tmp_path, {"canary": {
            "waf_statuses": [403, 418, 429, 503],
            "waf_markers": ["captcha", "cloudflare", "teapot"],
        }})
        tools, store = _tools(tmp_path, lab.base, policy=policy)
        auth = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/401"}, {"role": "worker"})
        assert any(s["signal"] == "auth_challenge"
                   for s in auth.get("_canary", [])), auth
        redirect = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/login-redirect",
            "follow_redirects": False}, {"role": "worker"})
        assert any(s["signal"] == "auth_challenge"
                   for s in redirect.get("_canary", [])), redirect
        waf = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/waf"}, {"role": "worker"})
        assert any(s["signal"] == "waf_or_rate_limit"
                   for s in waf.get("_canary", [])), waf
        rate = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/429"}, {"role": "worker"})
        assert any(s["signal"] == "waf_or_rate_limit"
                   for s in rate.get("_canary", [])), rate
        teapot = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/teapot"}, {"role": "worker"})
        assert any(s["signal"] == "waf_or_rate_limit"
                   for s in teapot.get("_canary", [])), teapot
        ok = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/ok"}, {"role": "worker"})
        assert "_canary" not in ok
        events = [e for e in store.list_events(limit=300)
                  if e.event_type == "canary.detected"]
        assert len(events) == 5
        kinds = {sig["signal"] for e in events for sig in e.payload["signals"]}
        assert kinds == {"auth_challenge", "waf_or_rate_limit"}
        store.close()
    finally:
        lab.close()


class _CanaryBackend(FakeBrowserBackend):
    def __init__(self):
        super().__init__()
        self.pending = [{
            "kind": "response", "url": "http://127.0.0.1:9999/private",
            "status": 401, "request_method": "GET",
            "headers": {"WWW-Authenticate": "Bearer"}}]

    def drain_network(self):
        records, self.pending = self.pending, []
        return records


def test_browser_network_canary_detects_auth_challenge(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    tool = BrowserTool(store=store, run_id="canary", workspace=tmp_path / "ws",
                       scope=HuntScope.build("http://127.0.0.1:9999"),
                       backend=_CanaryBackend())
    result = tool.execute({"action": "goto",
                           "url": "http://127.0.0.1:9999/private"})
    assert result["status"] == 200
    events = [e for e in store.list_events(limit=200)
              if e.event_type == "canary.detected"]
    assert events and events[-1].payload["source"] == "browser"
    assert any(s["signal"] == "auth_challenge"
               for s in events[-1].payload["signals"])
    tool.close()
    store.close()


def test_policy_applies_to_codemode_inner_calls(tmp_path):
    lab = _Lab()
    try:
        policy = _policy(tmp_path, {"http": {"deny_methods": ["DELETE"]}})
        tools, store = _tools(tmp_path, lab.base, policy=policy)
        code = (
            "ok = http_request('GET', %r)\n"
            "denied = http_request('DELETE', %r)\n"
            "result = {'ok': ok.get('status'), 'denied': denied}\n"
            % (lab.base + "/ok", lab.base + "/ok")
        )
        out = tools.execute("execute_code", {"code": code}, {"role": "worker"})
        assert out["result"]["ok"] == 200, out
        assert out["result"]["denied"]["error"] == "policy_denied", out
        assert policy.stats()["total"] == 1
        store.close()
    finally:
        lab.close()


def test_team_engine_wires_policy_and_browser_canary(tmp_path):
    lab = _Lab()
    try:
        policy = _policy(tmp_path, {
            "tools": {"deny": ["shell"]},
            "canary": {"waf_markers": ["teapot"]},
        })
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Check", "instruction": "check",
                "reason": "policy wiring"}, call_id="p1"),
            text_response("queued"),
            tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
        ], model="planner-model")
        worker = ScriptedProvider(responses=[
            tool_call_response("shell", {"command": "echo hi"}, call_id="w1"),
            text_response("done"),
        ], model="worker-model")
        store = EventStore(tmp_path / "lasr.db")
        config = HuntConfig(goal="policy wiring", target=lab.base,
                            workspace=tmp_path / "ws", mode="team",
                            workers=1, policy_path=tmp_path / "policy.json")
        engine = TeamEngine(planner, worker, store, config)
        assert isinstance(engine.policy, PolicyGate)
        assert engine.browser.canary_config == {"waf_markers": ["teapot"]}
        assert engine.tools.gate.policy is engine.policy
        summary = engine.run()
        assert summary.status == "finished"
        assert any("policy_denied" in str(m.get("content", ""))
                   for m in worker.calls[-1]["messages"])
        store.close()
    finally:
        lab.close()


def test_rabbit_hole_cap_blocks_probing_until_write_back(tmp_path):
    lab = _Lab()
    try:
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Probe paths", "instruction": "probe",
                "reason": "test rabbit-hole cap"}, call_id="p1"),
            text_response("queued"),
            tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
        ], model="planner-model")
        worker = ScriptedProvider(responses=[
            tool_call_response("http_request", {
                "method": "GET", "url": lab.base + "/a"}, call_id="w1"),
            tool_call_response("http_request", {
                "method": "GET", "url": lab.base + "/b"}, call_id="w2"),
            tool_call_response("http_request", {
                "method": "GET", "url": lab.base + "/c"}, call_id="w3"),
            tool_call_response("add_note", {
                "text": "found something", "category": "fact"}, call_id="w4"),
            text_response("done"),
        ], model="worker-model")
        store = EventStore(tmp_path / "lasr.db")
        config = HuntConfig(goal="rabbit hole", target=lab.base,
                            workspace=tmp_path / "ws", mode="team",
                            workers=1, max_rabbit_hole_calls=2)
        summary = TeamEngine(planner, worker, store, config).run()
        assert summary.status == "finished"
        assert summary.intents_by_state == {"done": 1}
        assert lab.seen == ["/a", "/b"]  # third probe blocked by the cap
        events = [e for e in store.list_events(limit=300)
                  if e.event_type == "hunt.rabbit_hole"]
        assert len(events) == 1
        assert events[0].payload["calls"] == 2
        assert events[0].payload["cap"] == 2
        assert len(summary.rabbit_holes) == 1
        assert any("rabbit-hole cap" in str(m.get("content", ""))
                   for m in worker.calls[-1]["messages"])
        store.close()
    finally:
        lab.close()
