"""Hermetic tests for operator-defined identities, session jars, and diffs."""
from __future__ import annotations

import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.identities import IdentityJar
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        self.seen: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.seen.append({"path": self.path,
                                 "headers": dict(self.headers)})
                auth = self.headers.get("Authorization", "")
                cookie = self.headers.get("Cookie", "")
                if self.path == "/login":
                    who = "alice" if "alice-token" in auth else "bob"
                    payload = json.dumps({"logged_in": who}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Set-Cookie",
                                     f"sid=session-{who}-secret; Path=/; HttpOnly")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if self.path == "/whoami":
                    if "session-alice-secret" in cookie:
                        who = "alice"
                    elif "session-bob-secret" in cookie:
                        who = "bob"
                    elif "alice-token" in auth:
                        who = "alice"
                    elif "bob-token" in auth:
                        who = "bob"
                    else:
                        who = "anonymous"
                    payload = json.dumps({"who": who}).encode()
                elif self.path == "/admin":
                    payload = (b"admin panel" if "alice-token" in auth
                               else b"forbidden")
                else:
                    payload = b"public page"
                self.send_response(200)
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


def _config(tmp_path, *, mode=0o644):
    path = tmp_path / "identities.json"
    path.write_text(json.dumps({"identities": {
        "alice": {"headers": {"Authorization": "Bearer alice-token-12345"},
                  "cookies": {"pref": "compact"}},
        "bob": {"headers": {"Authorization": "Bearer bob-token-67890"}},
        "anon": {"headers": {}},
    }}), encoding="utf-8")
    os.chmod(path, mode)
    return path


def _tools(tmp_path, target, jar=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="ident", workspace=tmp_path / "ws",
                         scope=HuntScope.build(target), identities=jar)
    return tools, store


def _event_json(store):
    rows = store._db.execute(  # noqa: SLF001 - test inspection
        "SELECT payload_json FROM events ORDER BY seq").fetchall()
    return "\n".join(row[0] for row in rows)


def test_identity_jar_loads_config_and_enforces_mode_600(tmp_path):
    path = _config(tmp_path, mode=0o644)
    jar_path = tmp_path / "jars.json"
    jar = IdentityJar.load(path, jar_path=jar_path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert jar.names() == ["alice", "anon", "bob"]
    assert jar.get("alice").headers["Authorization"] == "Bearer alice-token-12345"
    assert jar.get("alice").cookies["pref"] == "compact"
    redacted = jar.redact_headers({"Authorization": "Bearer alice-token-12345",
                                   "Set-Cookie": "sid=session-alice-secret",
                                   "Content-Type": "application/json"})
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["Set-Cookie"] == "[REDACTED]"
    assert redacted["Content-Type"] == "application/json"
    assert "alice-token-12345" not in jar.redact_text(
        "Bearer alice-token-12345")


def test_http_request_identity_sends_headers_and_redacts_secrets(tmp_path):
    lab = _Lab()
    try:
        jar = IdentityJar.load(_config(tmp_path),
                               jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/whoami",
            "identity": "alice"}, {"role": "worker", "intent_id": "i1"})
        assert result.get("error") is None, result
        assert result["identity"] == "alice"
        assert json.loads(result["body"])["who"] == "alice"
        seen = lab.seen[-1]["headers"]
        assert seen["Authorization"] == "Bearer alice-token-12345"
        assert "pref=compact" in seen.get("Cookie", "")
        events = _event_json(store)
        assert "alice-token-12345" not in events
        assert "session-alice-secret" not in events
        assert "compact" not in events
        store.close()
    finally:
        lab.close()


def test_identity_session_cookie_persists_across_requests_and_restart(tmp_path):
    lab = _Lab()
    try:
        jar_path = tmp_path / "jars.json"
        jar = IdentityJar.load(_config(tmp_path), jar_path=jar_path)
        tools, store = _tools(tmp_path, lab.base, jar)
        login = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/login",
            "identity": "alice"}, {"role": "worker", "intent_id": "i1"})
        assert login["status"] == 200, login
        assert stat.S_IMODE(jar_path.stat().st_mode) == 0o600
        who = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/whoami",
            "identity": "alice"}, {"role": "worker", "intent_id": "i1"})
        assert json.loads(who["body"])["who"] == "alice"
        assert "session-alice-secret" in lab.seen[-1]["headers"].get("Cookie", "")
        store.close()

        reloaded = IdentityJar.load(_config(tmp_path), jar_path=jar_path)
        tools2, store2 = _tools(tmp_path / "second", lab.base, reloaded)
        who2 = tools2.execute("http_request", {
            "method": "GET", "url": lab.base + "/whoami",
            "identity": "alice"}, {"role": "worker", "intent_id": "i2"})
        assert json.loads(who2["body"])["who"] == "alice"
        assert "session-alice-secret" in lab.seen[-1]["headers"].get("Cookie", "")
        store2.close()
    finally:
        lab.close()


def test_anonymous_identity_alias_works_without_operator_config(tmp_path):
    lab = _Lab()
    try:
        jar = IdentityJar.load(_config(tmp_path),
                               jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path / "with-jar", lab.base, jar)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/whoami",
            "identity": "anonymous"}, {"role": "worker", "intent_id": "i1"})
        assert result.get("status") == 200, result
        assert json.loads(result["body"])["who"] == "anonymous"
        assert "Authorization" not in lab.seen[-1]["headers"]
        store.close()

        tools2, store2 = _tools(tmp_path / "no-jar", lab.base, None)
        result2 = tools2.execute("http_request", {
            "method": "GET", "url": lab.base + "/whoami",
            "identity": "anonymous"}, {"role": "worker", "intent_id": "i2"})
        assert result2.get("status") == 200, result2
        assert json.loads(result2["body"])["who"] == "anonymous"
        store2.close()
    finally:
        lab.close()


def test_configured_anonymous_identity_keeps_its_headers(tmp_path):
    lab = _Lab()
    try:
        path = tmp_path / "identities.json"
        path.write_text(json.dumps({"identities": {
            "anonymous": {"headers": {
                "Authorization": "Bearer alice-token-12345"}}}}),
            encoding="utf-8")
        os.chmod(path, 0o600)
        jar = IdentityJar.load(path, jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path / "configured", lab.base, jar)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/whoami",
            "identity": "anonymous"}, {"role": "worker", "intent_id": "i1"})
        assert result.get("status") == 200, result
        assert json.loads(result["body"])["who"] == "alice"
        store.close()
    finally:
        lab.close()


def test_unknown_identity_denied_through_gate(tmp_path):
    lab = _Lab()
    try:
        jar = IdentityJar.load(_config(tmp_path),
                               jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/whoami",
            "identity": "ghost"}, {"role": "worker", "intent_id": "i1"})
        assert result["error"] == "unknown_identity", result
        assert lab.seen == []
        decisions = [e for e in store.list_events(limit=100)
                     if e.event_type == "gate.decision"]
        assert decisions and decisions[-1].payload.get("reason") == "unknown_identity"
        store.close()
    finally:
        lab.close()


def test_identity_request_still_scope_checked(tmp_path):
    lab = _Lab()
    try:
        jar = IdentityJar.load(_config(tmp_path),
                               jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        result = tools.execute("http_request", {
            "method": "GET", "url": "http://evil.example.test/",
            "identity": "alice"}, {"role": "worker", "intent_id": "i1"})
        assert result.get("denied") is True
        assert result["error"] == "out_of_scope"
        store.close()
    finally:
        lab.close()


def test_identity_diff_compares_responses_and_records_event(tmp_path):
    lab = _Lab()
    try:
        jar = IdentityJar.load(_config(tmp_path),
                               jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        diff = tools.execute("identity_diff", {
            "method": "GET", "url": lab.base + "/admin",
            "identities": ["alice", "bob"]},
            {"role": "worker", "intent_id": "i1"})
        assert diff.get("error") is None, diff
        assert diff["different"] is True
        assert diff["same_status"] is True
        assert diff["same_body"] is False
        by_name = {item["identity"]: item for item in diff["responses"]}
        assert by_name["alice"]["status"] == 200
        assert by_name["bob"]["status"] == 200
        assert by_name["alice"]["evidence_sha256"] != by_name["bob"]["evidence_sha256"]
        events = [e for e in store.list_events(limit=200)
                  if e.event_type == "identity.diff"]
        assert events and events[-1].payload["different"] is True
        assert "alice-token-12345" not in _event_json(store)

        same = tools.execute("identity_diff", {
            "method": "GET", "url": lab.base + "/public",
            "identities": ["alice", "bob"]},
            {"role": "worker", "intent_id": "i1"})
        assert same["different"] is False
        assert same["same_body"] is True
        store.close()
    finally:
        lab.close()


def test_identity_diff_requires_two_identities_and_scope(tmp_path):
    lab = _Lab()
    try:
        jar = IdentityJar.load(_config(tmp_path),
                               jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        one = tools.execute("identity_diff", {
            "method": "GET", "url": lab.base + "/public",
            "identities": ["alice"]}, {"role": "worker"})
        assert one["error"] == "need_two_identities", one
        denied = tools.execute("identity_diff", {
            "method": "GET", "url": "http://evil.example.test/",
            "identities": ["alice", "bob"]}, {"role": "worker"})
        assert denied.get("denied") is True
        store.close()
    finally:
        lab.close()


def test_engine_wires_identities_config(tmp_path):
    from lasr.engine import HuntConfig, HuntEngine
    from lasr.llm import ScriptedProvider, text_response, tool_call_response

    lab = _Lab()
    try:
        config_path = _config(tmp_path)
        store = EventStore(tmp_path / "engine.db")
        provider = ScriptedProvider(responses=[
            tool_call_response("http_request", {
                "method": "GET", "url": lab.base + "/whoami",
                "identity": "alice"}, call_id="c1"),
            text_response("done"),
        ])
        config = HuntConfig(goal="check identity", target=lab.base,
                            workspace=tmp_path / "ws",
                            identities_path=config_path, max_steps=4)
        summary = HuntEngine(provider, store, config).run()
        assert summary.status == "finished"
        assert lab.seen and lab.seen[-1]["headers"]["Authorization"] == \
            "Bearer alice-token-12345"
        assert "alice-token-12345" not in _event_json(store)
        store.close()
    finally:
        lab.close()


def test_codemode_http_request_identity_and_diff(tmp_path):
    lab = _Lab()
    try:
        jar = IdentityJar.load(_config(tmp_path),
                               jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        code = f"""
r = http_request('GET', '{lab.base}/whoami', identity='alice')
d = identity_diff('{lab.base}/admin', identities=['alice', 'bob'])
print(r['identity'], d['different'])
"""
        result = tools.execute("execute_code", {"code": code},
                               {"role": "worker", "intent_id": "i1"})
        assert result["status"] == "ok", result
        assert "alice True" in result["stdout"]
        assert result["inner_calls"] == 2
        store.close()
    finally:
        lab.close()
