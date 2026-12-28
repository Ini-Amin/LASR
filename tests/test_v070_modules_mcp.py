"""End-to-end MCP & CLI integration tests for analyze_js, run_probe_recipe, and correlate_leads."""
from __future__ import annotations

import http.server
import socketserver
import threading
from pathlib import Path
from typing import Any

import pytest

from lasr.cli import build_parser
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import TOOLS, HarnessMCPServer
from lasr.store import EventStore


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_lab() -> tuple[_ThreadedHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str,
                  extra: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/static/app.js":
                js = (
                    "window.addEventListener('message', (e) => { document.body.innerHTML = e.data; });\n"
                    "async function loadUser(id) { return fetch(`/api/v1/users/${id}/profile`, "
                    "{ headers: { 'X-CSRF-Token': 'abc' } }); }\n"
                ).encode("utf-8")
                self._send(200, js, "application/javascript")
                return
            if self.path == "/api/items/99":
                if self.headers.get("Authorization") == "Bearer token-99":
                    self._send(200, b'{"id":"99","owner":"alice"}', "application/json")
                    return
                self._send(401, b'{"error":"unauthorized"}', "application/json")
                return
            self._send(404, b'{"error":"not_found"}', "application/json")

        def do_POST(self) -> None:
            if self.path == "/api/token":
                self._send(200, b'{"token":"token-99","item_id":"99"}', "application/json")
                return
            self._send(404, b'{"error":"not_found"}', "application/json")

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _mcp(server: HarnessMCPServer, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    resp = server.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None
    return resp["result"]["structuredContent"]


@pytest.fixture()
def lab():
    srv, port = _start_lab()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


def test_mcp_analyze_js_probe_recipe_and_correlate_leads_end_to_end(
    lab: tuple[str, int],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    base_url, port = lab
    scope = [f"http://127.0.0.1:{port}"]
    store = EventStore(str(tmp_path / "v070.db"))
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(adapter, coordinator_token="coord-v070")
        assert len(TOOLS) == 38

        # 1. Offline analyze_js works without claim/run
        offline_js = _mcp(server, "analyze_js", {
            "source": "const u = new URLSearchParams(location.search).get('next'); location.href = u;",
            "source_name": "router.js",
        })
        assert offline_js["ok"] is True
        assert offline_js["mode"] == "offline"
        assert offline_js["finding_count"] >= 1

        # Create run + intent + claim
        assert _mcp(server, "create_run", {
            "run_id": "run-v070", "target": base_url, "scope": scope,
            "coordinator_token": "coord-v070",
        })["ok"] is True
        assert _mcp(server, "add_intent", {
            "coordinator_token": "coord-v070",
            "packet": {
                "schema_version": "0.1.0",
                "run_id": "run-v070", "intent_id": "int-1",
                "idempotency_key": "task-v070-int-1",
                "target": base_url, "scope": scope,
                "objective": "Audit JS bundle, multi-step API recipe, and correlate leads",
                "constraints": ["loopback test"],
                "budget": {"minutes": 10, "tool_calls": 40, "tokens": None},
                "evidence_required": ["response"],
                "lease_seconds": 120,
            },
        })["ok"] is True
        claim = _mcp(server, "claim", {
            "run_id": "run-v070", "intent_id": "int-1",
            "worker_id": "worker-1", "idempotency_key": "claim-v070-1",
        })
        assert claim["ok"] is True
        tok = claim["claim_token"]

        # 2. Online analyze_js over loopback bundle URL stores EventStore evidence
        online_js = _mcp(server, "analyze_js", {
            "run_id": "run-v070", "intent_id": "int-1",
            "worker_id": "worker-1", "claim_token": tok,
            "url": f"{base_url}/static/app.js",
        })
        assert online_js["ok"] is True
        assert online_js["mode"] == "online"
        assert online_js["evidence_ref"].startswith("sha256:")
        checks = {f["check"] for f in online_js["findings"]}
        assert "dynamic_fetch_path_template" in checks
        assert "postmessage_missing_origin_check" in checks
        assert "unsafe_dom_sink" in checks
        assert "X-CSRF-Token" in online_js["inventory"]["custom_headers"]

        # 3. run_probe_recipe executes multi-step extraction + diff via observe_http
        recipe = _mcp(server, "run_probe_recipe", {
            "run_id": "run-v070", "intent_id": "int-1",
            "worker_id": "worker-1", "claim_token": tok,
            "steps": [
                {
                    "name": "mint",
                    "method": "POST",
                    "url": f"{base_url}/api/token",
                    "extract": {"token": "json:$.token", "item_id": "json:$.item_id"},
                    "assert_status": [200],
                },
                {
                    "name": "authed",
                    "method": "GET",
                    "url": f"{base_url}/api/items/{{{{item_id}}}}",
                    "headers": {"Authorization": "Bearer {{token}}"},
                    "assert_status": [200],
                    "assert_contains": ["alice"],
                },
                {
                    "name": "unauthed",
                    "method": "GET",
                    "url": f"{base_url}/api/items/{{{{item_id}}}}",
                    "kind": "negative_control",
                    "assert_status": [401],
                },
            ],
            "comparisons": [
                {"name": "auth_diff", "baseline_step": "authed", "candidate_step": "unauthed"}
            ],
        })
        assert recipe["ok"] is True
        assert recipe["all_assertions_passed"] is True
        assert recipe["extracted_vars"]["token"] == "[REDACTED]"
        assert recipe["extracted_vars"]["item_id"] == "99"
        assert len(recipe["step_evidence_refs"]) == 3
        assert recipe["evidence_ref"].startswith("sha256:")
        assert recipe["comparisons"][0]["diff"]["status_match"] is False

        # Submit leads from analysis, then run correlate_leads
        submit = _mcp(server, "submit_result", {
            "worker_id": "worker-1", "claim_token": tok,
            "packet": {
                "schema_version": "0.1.0",
                "run_id": "run-v070", "intent_id": "int-1",
                "idempotency_key": "submit-v070-1",
                "status": "held",
                "summary": "Captured JS postMessage and dynamic fetch leads",
                "blockers": ["requires browser follow-up verification"],
                "evidence_refs": [online_js["evidence_ref"], recipe["step_evidence_refs"][1]],
                "negative_control_ref": recipe["step_evidence_refs"][2],
                "coverage_delta": [{
                    "host": "127.0.0.1", "method": "GET", "path": "/static/app.js",
                    "test_class": "xss", "status": "tested",
                }],
                "leads": [
                    {
                        "title": "postMessage listener missing origin check",
                        "summary": "app.js listens to message events without verifying event.origin",
                        "category": "postmessage",
                        "severity_hint": "medium",
                        "evidence_ref": online_js["evidence_ref"],
                    },
                    {
                        "title": "Unsafe innerHTML DOM sink in app.js",
                        "summary": "innerHTML sink receives message payload directly",
                        "category": "dom_sink",
                        "severity_hint": "high",
                        "evidence_ref": online_js["evidence_ref"],
                    },
                ],
                "usage": {"tool_calls": 4, "minutes": 1, "tokens": None},
            },
        })
        assert submit["ok"] is True, submit

        corr = _mcp(server, "correlate_leads", {"run_id": "run-v070"})
        assert corr["ok"] is True
        assert corr["correlation_count"] >= 1
        rule_ids = {c["rule_id"] for c in corr["correlations"]}
        assert "postmessage_plus_dom_sink" in rule_ids
        assert len(corr["recommended_intents"]) >= 1
    finally:
        store.close()


def test_cli_registers_new_subcommands() -> None:
    parser = build_parser()
    cases = (
        ("js-audit", ["js-audit", "--file", "a.js"]),
        ("probe-recipe", ["probe-recipe", "--file", "r.json"]),
        ("correlate-leads", ["correlate-leads", "--db", "a.db", "--run-id", "r1"]),
    )
    for expected, argv in cases:
        parsed = parser.parse_args(argv)
        assert parsed.command == expected
