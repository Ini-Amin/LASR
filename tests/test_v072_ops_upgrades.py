"""End-to-end tests for v0.7.2 operational upgrades & review fixes:
1. search_evidence (full-text & regex search over EventStore + nonce framing)
2. export_har (sanitized HAR 1.2 export with zero raw credentials)
3. add_intents_batch (atomic pre-validation + auto-seeding from sitemap)
4. record_finding duplicate detection (same evidence & semantic match)
5. capture_interactive_session (mode-0600 storageState + harness auto-import)
6. Live dashboard harness monitor (/harness, /api/harness/runs, /api/harness/status)
7. release_gate local home directory path hygiene check
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from lasr.dashboard import DashboardServer
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.output import parse_frame
from lasr.release_gate import _document
from lasr.sessions import capture_interactive_session
from lasr.store import EventStore


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_api_lab() -> tuple[_ThreadedHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/api/orders/101"):
                body = b'{"order_id":"ORD-99101","owner":"alice@shop.invalid","total":42}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie", "sid=super_secret_cookie_12345; HttpOnly")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/api/orders/102"):
                body = b'{"error":"forbidden","code":"ACCESS_DENIED"}'
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


@pytest.fixture()
def api_lab():
    srv, port = _start_api_lab()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


def _mcp(server: HarnessMCPServer, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    resp = server.handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None
    return resp["result"]


def test_search_evidence_export_har_batch_intents_and_finding_dedup(
    api_lab: tuple[str, int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    base_url, port = api_lab
    scope = [f"http://127.0.0.1:{port}"]
    db_path = tmp_path / "v072.db"
    store = EventStore(str(db_path))
    adapter = HarnessAdapter(store)
    try:
        server = HarnessMCPServer(adapter, coordinator_token="coord-72")
        assert _mcp(server, "create_run", {
            "run_id": "run-72", "target": base_url, "scope": scope,
            "coordinator_token": "coord-72",
        })["structuredContent"]["ok"] is True

        # 1. Atomic batch rollback: 2nd packet widens scope -> 0 intents written!
        bad_batch = _mcp(server, "add_intents_batch", {
            "coordinator_token": "coord-72",
            "packets": [
                {
                    "schema_version": "0.1.0", "run_id": "run-72",
                    "intent_id": "int-good", "idempotency_key": "task-good-0001",
                    "target": base_url, "scope": scope,
                    "objective": "Valid intent", "constraints": [],
                    "budget": {"minutes": 10, "tool_calls": 20, "tokens": None},
                    "evidence_required": ["response", "negative_control"],
                    "lease_seconds": 120,
                },
                {
                    "schema_version": "0.1.0", "run_id": "run-72",
                    "intent_id": "int-bad", "idempotency_key": "task-bad-0001",
                    "target": "https://evil.invalid", "scope": ["https://evil.invalid"],
                    "objective": "Out of scope", "constraints": [],
                    "budget": {"minutes": 10, "tool_calls": 20, "tokens": None},
                    "evidence_required": ["response"],
                    "lease_seconds": 120,
                },
            ],
        })["structuredContent"]
        assert bad_batch["ok"] is False
        assert bad_batch["error"] == "scope"
        assert adapter.status("run-72")["intents"] == []

        # Valid batch creates 2 intents atomically
        good_batch = _mcp(server, "add_intents_batch", {
            "coordinator_token": "coord-72",
            "packets": [
                {
                    "schema_version": "0.1.0", "run_id": "run-72",
                    "intent_id": "int-1", "idempotency_key": "task-1-0001",
                    "target": base_url, "scope": scope,
                    "objective": "Inspect orders endpoint", "constraints": [],
                    "budget": {"minutes": 10, "tool_calls": 20, "tokens": None},
                    "evidence_required": ["response", "negative_control"],
                    "lease_seconds": 120,
                },
                {
                    "schema_version": "0.1.0", "run_id": "run-72",
                    "intent_id": "int-2", "idempotency_key": "task-2-0001",
                    "target": base_url, "scope": scope,
                    "objective": "Secondary verification", "constraints": [],
                    "budget": {"minutes": 10, "tool_calls": 20, "tokens": None},
                    "evidence_required": ["response", "negative_control"],
                    "lease_seconds": 120,
                },
            ],
        })["structuredContent"]
        assert good_batch["ok"] is True
        assert good_batch["created_count"] == 2

        tok = _mcp(server, "claim", {
            "run_id": "run-72", "intent_id": "int-1",
            "worker_id": "w1", "idempotency_key": "claim-72-0001",
        })["structuredContent"]["claim_token"]

        obs1 = _mcp(server, "observe_http", {
            "run_id": "run-72", "intent_id": "int-1",
            "worker_id": "w1", "claim_token": tok,
            "url": f"{base_url}/api/orders/101?api_key=raw_secret_key_999",
            "headers": {"Authorization": "Bearer super_secret_jwt_abc"},
            "identity_label": "bob",
            "kind": "response",
        })["structuredContent"]
        obs2 = _mcp(server, "observe_http", {
            "run_id": "run-72", "intent_id": "int-1",
            "worker_id": "w1", "claim_token": tok,
            "url": f"{base_url}/api/orders/102",
            "identity_label": "charlie",
            "kind": "negative_control",
        })["structuredContent"]

        # 2. search_evidence finds ORD-99101 via literal & regex and nonce-frames output
        s_res = _mcp(server, "search_evidence", {
            "run_id": "run-72", "query": r"ORD-\d{5}", "regex": True,
        })
        assert s_res["isError"] is False
        assert parse_frame(s_res["content"][0]["text"]) is not None
        s_data = s_res["structuredContent"]
        assert s_data["match_count"] == 1
        assert s_data["matches"][0]["evidence_ref"] == obs1["evidence_ref"]
        assert "ORD-99101" in s_data["matches"][0]["snippets"][0]
        assert "super_secret_jwt_abc" not in json.dumps(s_data)

        # 3. export_har produces valid sanitized HAR 1.2 with zero leaked secrets
        har_res = _mcp(server, "export_har", {"run_id": "run-72"})["structuredContent"]
        assert har_res["ok"] is True
        assert har_res["entry_count"] == 2
        assert har_res["har"]["log"]["version"] == "1.2"
        har_text = json.dumps(har_res["har"])
        assert "super_secret_jwt_abc" not in har_text
        assert "super_secret_cookie_12345" not in har_text
        assert "raw_secret_key_999" not in har_text

        # 4. add_intents_batch(from_sitemap_untested=True) seeds follow-up intents
        seeded = _mcp(server, "add_intents_batch", {
            "coordinator_token": "coord-72",
            "run_id": "run-72",
            "from_sitemap_untested": True,
            "max_intents": 5,
        })["structuredContent"]
        assert seeded["ok"] is True
        assert seeded["created_count"] >= 1

        # 5. record_finding flags duplicate_of when a second finding reuses same evidence
        assert _mcp(server, "submit_result", {
            "worker_id": "w1", "claim_token": tok,
            "packet": {
                "schema_version": "0.1.0", "run_id": "run-72",
                "intent_id": "int-1", "idempotency_key": "res-72-0001",
                "status": "confirmed", "summary": "Cross-user order read",
                "evidence_refs": [obs1["evidence_ref"]],
                "negative_control_ref": obs2["evidence_ref"],
                "coverage_delta": [{
                    "host": "127.0.0.1", "method": "GET",
                    "path": "/api/orders/101", "test_class": "access_control",
                    "status": "finding",
                }],
                "blockers": [], "next_intent": None,
                "usage": {"tool_calls": 2, "minutes": 1.0, "tokens": None},
            },
        })["structuredContent"]["ok"] is True

        f1 = _mcp(server, "record_finding", {
            "coordinator_token": "coord-72",
            "run_id": "run-72", "intent_id": "int-1",
            "idempotency_key": "find-72-0001",
            "finding": {
                "finding_id": "f-ord-1",
                "title": "Cross-user BOLA on /api/orders/{id}",
                "severity": "high",
                "description": "Bob can read Alice order ORD-99101.",
                "verification_method": "dual-actor HTTP observation",
                "evidence_ref": obs1["evidence_ref"],
                "evidence_quote": "alice@shop.invalid",
                "caller_privilege": "user",
                "upstream_verified": True,
                "negative_control_ref": obs2["evidence_ref"],
            },
        })["structuredContent"]
        assert f1["status"] == "confirmed"
        assert "duplicate_of" not in f1

        f2 = _mcp(server, "record_finding", {
            "coordinator_token": "coord-72",
            "run_id": "run-72", "intent_id": "int-1",
            "idempotency_key": "find-72-0002",
            "finding": {
                "finding_id": "f-ord-2",
                "title": "Renamed duplicate order exposure",
                "severity": "high",
                "description": "Same underlying order endpoint leak.",
                "verification_method": "dual-actor HTTP observation",
                "evidence_ref": obs1["evidence_ref"],
                "evidence_quote": "alice@shop.invalid",
                "caller_privilege": "user",
                "upstream_verified": True,
                "negative_control_ref": obs2["evidence_ref"],
            },
        })["structuredContent"]
        assert f2["duplicate_of"] == "f-ord-1"
        assert f2["duplicate_reason"] == "same_evidence_sha256"

        # 6. Interactive session capture saves mode-0600 file & imports into run
        out_state = tmp_path / "alice_state.json"
        cap = capture_interactive_session(
            url=f"{base_url}/login",
            session_id="alice",
            out_path=out_state,
            db_path=db_path,
            run_id="run-72",
            capture_fn=lambda _u, **_kw: {
                "cookies": [{
                    "name": "session_id",
                    "value": "raw_interactive_cookie_777",
                    "domain": "127.0.0.1",
                    "path": "/",
                    "secure": False,
                }],
                "origins": [{
                    "origin": base_url,
                    "localStorage": [{"name": "access_token", "value": "raw_ls_jwt_888"}],
                }],
            },
        )
        assert cap["cookie_count"] == 1
        assert cap["cookie_names"] == ["session_id"]
        assert cap["local_storage_keys"] == ["access_token"]
        assert cap["imported_to_run"] == "run-72"
        assert "raw_interactive_cookie_777" not in json.dumps(cap)
        assert "raw_ls_jwt_888" not in json.dumps(cap)
        assert out_state.is_file()
        assert (out_state.stat().st_mode & 0o077) == 0

        # 7. Live dashboard serves /harness, /api/harness/runs, and /api/harness/status
        dash = DashboardServer(str(db_path), host="127.0.0.1", port=0)
        dash.start()
        loopback_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            dash_base = f"http://127.0.0.1:{dash.port}"
            with loopback_opener.open(f"{dash_base}/harness", timeout=5) as r:
                assert r.status == 200
                assert b"LASR Live Harness Monitor" in r.read()
            with loopback_opener.open(f"{dash_base}/api/harness/runs", timeout=5) as r:
                runs_data = json.loads(r.read().decode("utf-8"))
                assert runs_data["count"] == 1
            with loopback_opener.open(
                f"{dash_base}/api/harness/status?run_id=run-72", timeout=5
            ) as r:
                st_data = json.loads(r.read().decode("utf-8"))
                assert st_data["run_id"] == "run-72"
                assert st_data["status"]["measured_usage"]["observations"] == 2
                assert st_data["sitemap"]["total_endpoints"] >= 2
        finally:
            dash.close()
    finally:
        adapter.close()
        store.close()


def test_release_gate_rejects_local_home_path_leak(tmp_path: Path) -> None:
    import hashlib
    rev_dir = tmp_path / "docs" / "reviews"
    rev_dir.mkdir(parents=True)
    leaked = rev_dir / "leak.md"
    raw = b"# Review\nArtifact: /home/alice/secret/run\n"
    leaked.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError, match="local home directory path"):
        _document(
            tmp_path,
            {"path": "docs/reviews/leak.md", "sha256": digest},
            "docs/reviews",
            "review",
        )
