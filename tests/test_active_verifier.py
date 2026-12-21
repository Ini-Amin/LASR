"""Hermetic tests for replay verification and deterministic minimization."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.active_verifier import (evaluate_replay, minimize_request,
                                  removable_fields, verify_replay)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path.startswith("/item"):
                    auth = self.headers.get("Authorization", "")
                    if "secret-token-12345" not in auth:
                        status, payload = 401, b"unauthorized"
                    elif "id=7" in self.path:
                        status, payload = 200, b'{"id": 7, "owner": "alice"}'
                    else:
                        status, payload = 200, b'{"id": null}'
                else:
                    status, payload = 200, b'{"ok": true}'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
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
    identities = tmp_path / "identities.json"
    identities.write_text(json.dumps({"identities": {
        "alice": {"headers": {"Authorization": "Bearer secret-token-12345"}}
    }}), encoding="utf-8")
    from lasr.identities import IdentityJar
    jar = IdentityJar.load(identities, jar_path=tmp_path / "jars.json")
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="verify",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(target), identities=jar)
    return tools, store


def test_evaluate_replay_exact_hash_quote_and_missing_executor():
    assert evaluate_replay({"status": 200, "evidence_sha256": "abc"},
                           expected_sha256="abc") == (True, "exact_sha256")
    assert evaluate_replay({"status": 200, "body": b"owner alice",
                            "evidence_sha256": "new"},
                           expected_sha256="old",
                           expected_quote="owner alice") == (True, "quote_contained")
    assert evaluate_replay({"error": "out_of_scope", "evidence_sha256": "abc"},
                           expected_sha256="abc") == (False, "error")
    assert evaluate_replay({"status": 200, "evidence_sha256": "abc"},
                           expected_sha256="zzz") == (False, "mismatch")
    result = verify_replay(None, {"method": "GET", "url": "http://x/"})
    assert result["attempted"] is False
    assert result["match_mode"] == "no_executor"


def test_minimize_request_removes_optional_header_and_query(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        request = {
            "method": "GET",
            "url": lab.base + "/item?id=7&debug=1",
            "headers": {"Authorization": "Bearer secret-token-12345",
                        "X-Trace": "noise"},
        }
        first = tools.execute("http_request", dict(request), {"role": "worker"})
        assert first["status"] == 200, first
        digest = first["evidence_sha256"]
        assert removable_fields(request) == [
            "header:Authorization", "header:X-Trace",
            "query:id", "query:debug"]
        outcome = minimize_request(
            tools, request, expected_sha256=digest, max_removals=4,
            context={"role": "reviewer"})
        assert outcome["matched"] is True
        assert outcome["match_mode"] == "exact_sha256"
        assert set(outcome["removed"]) == {"header:X-Trace", "query:debug"}
        assert "Authorization" in outcome["request"]["headers"]
        assert "X-Trace" not in outcome["request"]["headers"]
        assert "id=7" in outcome["request"]["url"]
        assert "debug=1" not in outcome["request"]["url"]
        assert "X-Trace" in request["headers"]
        assert outcome["attempts"] >= 4
        store.close()
    finally:
        lab.close()


def test_verify_replay_quote_match_for_dynamic_body(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        outcome = verify_replay(
            tools, {"method": "GET", "url": lab.base + "/item?id=7",
                    "headers": {"Authorization": "Bearer secret-token-12345"}},
            expected_sha256="stale-hash", expected_quote='"owner": "alice"',
            context={"role": "reviewer"})
        assert outcome["attempted"] is True
        assert outcome["matched"] is True
        assert outcome["match_mode"] == "quote_contained"
        store.close()
    finally:
        lab.close()
