"""Unit & MCP tests for LASR web_compliance (OWASP CSRF enforcement & SPA path hygiene)."""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path
from typing import Any

import pytest

from lasr.cli import build_parser
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.network_guard import NetworkGuard
from lasr.store import EventStore
from lasr.web_compliance import (
    WebComplianceError,
    audit_client_path_resolution,
    audit_csrf_enforcement,
    cmd_compliance_audit,
)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_csrf_lab() -> tuple[_ThreadedHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if self.path == "/api/weak-profile":
                # Accepts missing token, swapped token, untrusted origin, AND text/plain JSON!
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception:
                    data = {}
                self._send(200, {"updated": True, "name": data.get("name", "ok")})
                return

            if self.path == "/api/strict-profile":
                origin = self.headers.get("Origin") or ""
                if origin and origin != "https://trusted.example":
                    self._send(403, {"error": "forbidden_origin"})
                    return
                if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                    self._send(415, {"error": "unsupported_media_type"})
                    return
                if self.headers.get("X-CSRF-Token") != "tok-actor-a":
                    self._send(403, {"error": "invalid_csrf"})
                    return
                self._send(200, {"updated": True})
                return

            self._send(404, {"error": "not_found"})

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


@pytest.fixture()
def csrf_lab():
    srv, port = _start_csrf_lab()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


def test_csrf_enforcement_detects_missing_controls_and_passes_strict(csrf_lab) -> None:
    base_url, port = csrf_lab
    scope = [f"http://127.0.0.1:{port}"]
    guard = NetworkGuard(allow_private=True)

    weak = audit_csrf_enforcement(
        url=f"{base_url}/api/weak-profile",
        method="POST",
        run_scope=scope,
        headers={"X-CSRF-Token": "tok-actor-a", "Cookie": "sid=alice"},
        json_body={"name": "alice"},
        csrf_header="X-CSRF-Token",
        actor_b_csrf_token="tok-actor-b",
        network_guard=guard,
    )
    weak_checks = {f["check"] for f in weak["findings"]}
    assert "csrf_missing_token_accepted" in weak_checks
    assert "csrf_cross_actor_token_accepted" in weak_checks
    assert "csrf_text_plain_json_accepted" in weak_checks

    strict = audit_csrf_enforcement(
        url=f"{base_url}/api/strict-profile",
        method="POST",
        run_scope=scope,
        headers={
            "Origin": "https://trusted.example",
            "X-CSRF-Token": "tok-actor-a",
            "Cookie": "sid=alice",
        },
        json_body={"name": "alice"},
        csrf_header="X-CSRF-Token",
        actor_b_csrf_token="tok-actor-b",
        network_guard=guard,
    )
    assert strict["baseline_accepted"] is True
    assert strict["finding_count"] == 0

    with pytest.raises(WebComplianceError, match="mutating HTTP method"):
        audit_csrf_enforcement(url=f"{base_url}/api/weak-profile", method="GET", run_scope=scope)


def test_client_path_resolution_detects_prefix_escape_and_safe_normalization() -> None:
    # Vulnerable SPA concatenates param into /api/users/<id>/profile
    bad = audit_client_path_resolution(
        base_url="https://app.example.invalid/profile",
        param_name="id",
        expected_api_prefix="/api/users/",
        control_records=[
            {"method": "GET", "url": "https://app.example.invalid/api/users/lasrpathctrl/profile"},
        ],
        probe_records=[
            {"method": "GET", "url": "https://app.example.invalid/api/users/lasrpathctrl/../lasrpathcheck/profile"},
        ],
    )
    # Normalization of /api/users/lasrpathctrl/../lasrpathcheck/profile stays under /api/users/!
    assert bad["finding_count"] == 0

    # Deeper escape outside /api/users/ (e.g. /api/users/profile/<id> with /api/users/ prefix)
    escaped = audit_client_path_resolution(
        base_url="https://app.example.invalid/profile",
        param_name="id",
        expected_api_prefix="/api/users/me/",
        control_records=[
            {"method": "GET", "url": "https://app.example.invalid/api/users/me/lasrpathctrl"},
        ],
        probe_records=[
            {"method": "GET", "url": "https://app.example.invalid/api/users/me/../../lasrpathcheck"},
        ],
    )
    assert escaped["finding_count"] == 1
    assert escaped["findings"][0]["check"] == "client_side_path_prefix_escape"
    assert escaped["escaped_requests"][0]["normalized_path"] == "/api/lasrpathcheck"


def test_mcp_and_cli_audit_compliance(
    csrf_lab, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    base_url, port = csrf_lab
    scope = [f"http://127.0.0.1:{port}"]

    # CLI csrf mode
    parser = build_parser()
    args = parser.parse_args([
        "compliance-audit", "--mode", "csrf",
        "--url", f"{base_url}/api/weak-profile",
        "--header", "X-CSRF-Token: tok-actor-a",
        "--json-body", '{"name":"alice"}',
        "--csrf-header", "X-CSRF-Token",
        "--allow-private", "--json",
    ])
    cmd_compliance_audit(args)
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["finding_count"] >= 2

    # MCP audit_compliance (both csrf & cspt modes)
    store = EventStore(str(tmp_path / "comp.db"))
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(adapter, coordinator_token="coord-c")
        adapter.create_run(run_id="r-comp", target=base_url, scope=scope)
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "r-comp", "intent_id": "i-c1",
            "idempotency_key": "task-comp-1", "target": base_url, "scope": scope,
            "objective": "verify compliance controls",
            "constraints": ["local"], "budget": {"minutes": 5, "tool_calls": 20, "tokens": None},
            "evidence_required": ["response"], "lease_seconds": 60,
        })
        tok = adapter.claim(
            run_id="r-comp", intent_id="i-c1", worker_id="w1",
            idempotency_key="claim-comp-1",
        )["claim_token"]

        res_csrf = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "audit_compliance",
                "arguments": {
                    "run_id": "r-comp", "intent_id": "i-c1",
                    "worker_id": "w1", "claim_token": tok,
                    "mode": "csrf",
                    "url": f"{base_url}/api/weak-profile",
                    "headers": {"X-CSRF-Token": "tok-actor-a"},
                    "json_body": {"name": "alice"},
                    "csrf_header": "X-CSRF-Token",
                    "actor_b_csrf_token": "tok-actor-b",
                },
            },
        })
        assert res_csrf is not None
        sc_csrf = res_csrf["result"]["structuredContent"]
        assert sc_csrf["ok"] is True
        assert sc_csrf["evidence_ref"].startswith("sha256:")
        assert sc_csrf["finding_count"] >= 3

        res_cspt = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "audit_compliance",
                "arguments": {
                    "run_id": "r-comp", "intent_id": "i-c1",
                    "worker_id": "w1", "claim_token": tok,
                    "mode": "cspt",
                    "url": f"{base_url}/app",
                    "param_name": "id",
                    "expected_api_prefix": "/api/users/me/",
                    "control_records": [
                        {"method": "GET", "url": f"{base_url}/api/users/me/lasrpathctrl"},
                    ],
                    "probe_records": [
                        {"method": "GET", "url": f"{base_url}/api/users/me/../../lasrpathcheck"},
                    ],
                },
            },
        })
        assert res_cspt is not None
        sc_cspt = res_cspt["result"]["structuredContent"]
        assert sc_cspt["ok"] is True
        assert sc_cspt["finding_count"] == 1
        assert sc_cspt["evidence_ref"].startswith("sha256:")
    finally:
        store.close()
