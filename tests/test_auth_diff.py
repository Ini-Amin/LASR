"""Hermetic tests for stateful auth differential probing."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.identities import IdentityJar
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

class _Lab:
    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                auth = self.headers.get("Authorization", "")
                cookie = self.headers.get("Cookie", "")
                role = "admin" if "admin-token" in auth else (
                    "user" if "user-token" in auth else "anonymous")
                if self.path == "/login":
                    payload = json.dumps({"role": role}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header(
                        "Set-Cookie",
                        f"sid=session-{role}-secret; Path=/; HttpOnly")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if self.path == "/api/profile":
                    if "session-admin-secret" in cookie:
                        status, payload = 200, b"admin profile"
                    elif "session-user-secret" in cookie:
                        status, payload = 200, b"user profile"
                    else:
                        status, payload = 401, b"login required"
                elif self.path == "/admin":
                    if role == "admin":
                        status, payload = 200, b"admin panel"
                    elif role == "user":
                        status, payload = 403, b"forbidden"
                    else:
                        status, payload = 401, b"login required"
                elif self.path == "/bola?user=2":
                    status = 200 if role in {"admin", "user"} else 401
                    payload = (b"target user 2" if status == 200
                               else b"login required")
                else:
                    status, payload = 200, b"public"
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

def _tools(tmp_path, target):
    path = tmp_path / "identities.json"
    path.write_text(json.dumps({"identities": {
        "alice": {"headers": {"Authorization": "Bearer admin-token-12345"}},
        "bob": {"headers": {"Authorization": "Bearer user-token-67890"}},
    }}), encoding="utf-8")
    jar = IdentityJar.load(path, jar_path=tmp_path / "jars.json")
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="authdiff",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(target), identities=jar)
    return tools, store

def test_auth_diff_stateful_login_sets_up_sessions_then_compares(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        result = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/api/profile",
            "identities": ["alice", "bob"], "include_anonymous": True,
            "setup_steps": [{"method": "GET", "url": lab.base + "/login"}],
            "allowed_identities": ["alice", "bob"],
            "denied_identities": ["anonymous"],
        }, {"role": "worker", "intent_id": "i1"})
        assert result.get("error") is None, result
        by_name = {item["identity"]: item for item in result["responses"]}
        assert by_name["alice"]["status"] == 200
        assert by_name["bob"]["status"] == 200
        assert by_name["anonymous"]["status"] == 401
        assert by_name["alice"]["setup"][0]["status"] == 200
        assert by_name["anonymous"]["setup"] == []
        assert result["verdict"] == "access_control_ok"
        assert result["violations"] == []
        events = store.events_by_type("identity.diff")
        assert events and events[-1].payload["tool"] == "auth_diff"
        assert events[-1].payload["verdict"] == "access_control_ok"
        assert "admin-token-12345" not in json.dumps(
            [event.payload for event in store.list_events(limit=500)])
        store.close()
    finally:
        lab.close()

def test_auth_diff_flags_unauthorized_access_and_missing_access(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        denied_success = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/bola?user=2",
            "identities": ["alice", "bob"],
            "denied_identities": ["bob"],
        }, {"role": "worker"})
        assert denied_success["verdict"] == "unauthorized_access"
        assert denied_success["violations"][0]["identity"] == "bob"
        assert denied_success["violations"][0]["status"] == 200

        missing = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/admin",
            "identities": ["alice", "bob"],
            "allowed_identities": ["bob"],
        }, {"role": "worker"})
        assert missing["verdict"] == "missing_access"
        assert missing["violations"][0]["kind"] == "allowed_identity_failed"
        assert missing["violations"][0]["status"] == 403

        clean = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/admin",
            "identities": ["alice", "bob"],
            "allowed_identities": ["alice"],
            "denied_identities": ["bob"],
        }, {"role": "worker"})
        assert clean["verdict"] == "access_control_ok"
        store.close()
    finally:
        lab.close()

def test_auth_diff_validates_identities_and_setup_steps(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        one = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/public",
            "identities": ["alice"]}, {"role": "worker"})
        assert one["error"] == "need_two_identities"
        bad = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/public",
            "identities": ["alice", "mallory"]}, {"role": "worker"})
        assert bad["error"] == "unknown_identity"
        bad_steps = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/public",
            "identities": ["alice", "bob"],
            "setup_steps": "login"}, {"role": "worker"})
        assert bad_steps["error"] == "invalid_setup_steps"
        out_of_scope = tools.execute("auth_diff", {
            "method": "GET", "url": lab.base + "/public",
            "identities": ["alice", "bob"],
            "setup_steps": [{"url": "http://evil.example.test/login"}]},
            {"role": "worker"})
        assert out_of_scope.get("error") == "out_of_scope"
        store.close()
    finally:
        lab.close()
