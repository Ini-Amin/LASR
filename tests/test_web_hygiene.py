"""Unit, loopback, CLI, and MCP tests for lasr.web_hygiene."""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from lasr.cli import build_parser
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.network_guard import NetworkGuard
from lasr.store import EventStore
from lasr.web_hygiene import (
    WebHygieneError,
    audit_cache_isolation,
    audit_redirect_and_host,
    audit_security_headers,
    audit_upload_isolation,
    cmd_hygiene_audit,
)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_hygiene_lab() -> tuple[_ThreadedHTTPServer, int]:
    suffix_cache: dict[str, bytes] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def version_string(self) -> str:
            return "strict-gateway"

        def _send(
            self,
            code: int,
            body: bytes,
            ctype: str = "text/html",
            extra: dict[str, str] | None = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            split = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(split.query)

            if split.path == "/weak-headers":
                body = (
                    b"<html><body>Traceback (most recent call last):\n"
                    b'  File "/app/views.py", line 42, in index\n</body></html>'
                )
                self._send(
                    200,
                    body,
                    "text/html",
                    {
                        "Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval' *",
                        "Server": "nginx/1.24.0",
                        "X-Powered-By": "Express",
                    },
                )
                return

            if split.path == "/strict-headers":
                self._send(
                    200,
                    b"<html><body>ok</body></html>",
                    "text/html",
                    {
                        "Content-Security-Policy": (
                            "default-src 'self'; object-src 'none'; "
                            "base-uri 'self'; frame-ancestors 'none'"
                        ),
                        "X-Frame-Options": "DENY",
                        "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "no-referrer",
                        "Permissions-Policy": "geolocation=()",
                    },
                )
                return

            if split.path == "/robots.txt":
                self._send(200, b"User-agent: *\nDisallow: /internal\n", "text/plain")
                return

            if split.path == "/.well-known/security.txt":
                self._send(200, b"Contact: mailto:sec@example.invalid\n", "text/plain")
                return

            if split.path == "/account":
                if self.headers.get("Authorization") == "Bearer secret-alice":
                    self._send(
                        200,
                        b'{"user":"alice","email":"alice@example.invalid"}',
                        "application/json",
                        {"Cache-Control": "private, no-store"},
                    )
                    return
                self._send(401, b'{"error":"unauthorized"}', "application/json")
                return

            if split.path.startswith("/account/lasr-check-") and split.path.endswith(".css"):
                if self.headers.get("Authorization") == "Bearer secret-alice":
                    data = b'{"user":"alice","email":"alice@example.invalid"}'
                    suffix_cache[split.path] = data
                    self._send(
                        200, data, "application/json",
                        {"Cache-Control": "public, max-age=300", "X-Cache": "MISS"},
                    )
                    return
                if split.path in suffix_cache:
                    self._send(
                        200, suffix_cache[split.path], "application/json",
                        {"Cache-Control": "public, max-age=300", "X-Cache": "HIT", "Age": "5"},
                    )
                    return
                self._send(401, b'{"error":"unauthorized"}', "application/json")
                return

            if split.path == "/login-redirect":
                nxt = (qs.get("next") or [""])[0]
                if nxt:
                    self._send(302, b"", "text/plain", {"Location": nxt})
                    return
                xfh = self.headers.get("X-Forwarded-Host")
                if xfh:
                    self._send(302, b"", "text/plain", {"Location": f"https://{xfh}/home"})
                    return
                self._send(200, b"login page", "text/html")
                return

            if split.path == "/uploads/avatar.svg":
                self._send(200, b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", "image/svg+xml")
                return

            if split.path == "/uploads/safe.bin":
                self._send(
                    200,
                    b"binary-data",
                    "application/octet-stream",
                    {
                        "Content-Disposition": "attachment; filename=safe.bin",
                        "X-Content-Type-Options": "nosniff",
                    },
                )
                return

            self._send(404, b"not found", "text/plain")

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


@pytest.fixture()
def hygiene_lab():
    srv, port = _start_hygiene_lab()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


def test_web_hygiene_all_four_modes_and_cli(hygiene_lab, capsys) -> None:
    base_url, port = hygiene_lab
    scope = [f"http://127.0.0.1:{port}"]
    guard = NetworkGuard(allow_private=True)

    # 1. Weak security headers + diagnostics + metadata
    weak = audit_security_headers(
        url=f"{base_url}/weak-headers",
        run_scope=scope,
        check_metadata_paths=True,
        network_guard=guard,
    )
    weak_checks = {f["check"] for f in weak["findings"]}
    assert {
        "csp_unsafe_inline_script",
        "csp_unsafe_eval_script",
        "csp_broad_script_source",
        "framing_protection_missing",
        "x_content_type_options_missing",
        "verbose_header_x_powered_by",
        "diagnostic_trace_python_traceback",
    } <= weak_checks
    assert weak["metadata_paths"]["/robots.txt"]["present"] is True
    assert weak["metadata_paths"]["/.well-known/security.txt"]["present"] is True

    strict = audit_security_headers(
        url=f"{base_url}/strict-headers",
        run_scope=scope,
        network_guard=guard,
    )
    assert strict["finding_count"] == 0

    # 2. Cache isolation across static suffix
    cache_rep = audit_cache_isolation(
        url=f"{base_url}/account",
        run_scope=scope,
        headers={"Authorization": "Bearer secret-alice"},
        network_guard=guard,
    )
    assert any(
        f["check"] == "authenticated_content_cached_across_suffix"
        for f in cache_rep["findings"]
    )

    # 3. Redirect allowlist + forwarding header reflection
    redir_rep = audit_redirect_and_host(
        url=f"{base_url}/login-redirect",
        run_scope=scope,
        redirect_params=["next"],
        network_guard=guard,
    )
    redir_checks = {f["check"] for f in redir_rep["findings"]}
    assert "redirect_allowlist_missing" in redir_checks
    assert "forwarding_header_reflected_in_location" in redir_checks

    with pytest.raises(WebHygieneError, match=r"\.invalid"):
        audit_redirect_and_host(
            url=f"{base_url}/login-redirect",
            run_scope=scope,
            audit_host="example.com",
            network_guard=guard,
        )

    # 4. Upload response-header isolation
    bad_up = audit_upload_isolation(
        url=f"{base_url}/uploads/avatar.svg",
        run_scope=scope,
        main_app_origin=base_url,
        network_guard=guard,
    )
    up_checks = {f["check"] for f in bad_up["findings"]}
    assert {
        "upload_missing_nosniff",
        "upload_inline_active_content",
        "upload_same_origin_without_sandbox",
    } <= up_checks

    safe_up = audit_upload_isolation(
        url=f"{base_url}/uploads/safe.bin",
        run_scope=scope,
        main_app_origin="https://app.example.invalid",
        network_guard=guard,
    )
    assert safe_up["finding_count"] == 0

    # 5. CLI hygiene-audit JSON output
    parser = build_parser()
    args = parser.parse_args([
        "hygiene-audit", "--mode", "upload_isolation",
        "--url", f"{base_url}/uploads/avatar.svg",
        "--main-app-origin", base_url,
        "--allow-private", "--json",
    ])
    cmd_hygiene_audit(args)
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["mode"] == "upload_isolation"
    assert cli_out["finding_count"] >= 3


def test_mcp_audit_web_hygiene_and_proof_level(
    hygiene_lab,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    base_url, port = hygiene_lab
    scope = [f"http://127.0.0.1:{port}"]
    store = EventStore(str(tmp_path / "hygiene.db"))
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(
            adapter, coordinator_token="coord-hyg", toolset="web",
        )
        assert server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "run-hyg", "target": base_url, "scope": scope,
                "coordinator_token": "coord-hyg",
            }},
        })["result"]["structuredContent"]["ok"] is True
        assert server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "add_intent", "arguments": {
                "coordinator_token": "coord-hyg",
                "packet": {
                    "schema_version": "0.1.0", "run_id": "run-hyg",
                    "intent_id": "int-hyg", "idempotency_key": "task-hyg-1",
                    "target": base_url, "scope": scope,
                    "objective": "Audit HTTP headers and upload isolation",
                    "constraints": [],
                    "budget": {"minutes": 10, "tool_calls": 20, "tokens": None},
                    "evidence_required": ["response", "negative_control"],
                    "lease_seconds": 120,
                },
            }},
        })["result"]["structuredContent"]["ok"] is True
        claim = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "claim", "arguments": {
                "run_id": "run-hyg", "intent_id": "int-hyg",
                "worker_id": "w1", "idempotency_key": "claim-hyg-1",
            }},
        })["result"]["structuredContent"]
        tok = claim["claim_token"]

        res_weak = server.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "audit_web_hygiene", "arguments": {
                "run_id": "run-hyg", "intent_id": "int-hyg",
                "worker_id": "w1", "claim_token": tok,
                "mode": "headers", "url": f"{base_url}/weak-headers",
                "kind": "response",
            }},
        })["result"]["structuredContent"]
        assert res_weak["ok"] is True
        assert res_weak["tool"] == "harness_hygiene_headers"
        assert res_weak["evidence_ref"].startswith("sha256:")
        assert res_weak["finding_count"] >= 5

        res_ctrl = server.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "audit_web_hygiene", "arguments": {
                "run_id": "run-hyg", "intent_id": "int-hyg",
                "worker_id": "w1", "claim_token": tok,
                "mode": "headers", "url": f"{base_url}/strict-headers",
                "kind": "negative_control",
            }},
        })["result"]["structuredContent"]
        assert res_ctrl["ok"] is True
        assert res_ctrl["finding_count"] == 0

        projection = adapter._require_run("run-hyg")
        intent = adapter._require_intent(projection, "int-hyg")
        level, basis = adapter._compute_proof_level(
            intent,
            evidence_sha=res_weak["sha256"],
            negative_sha=res_ctrl["sha256"],
        )
        assert level == 3
        assert basis == "lasr_dual_observation"
    finally:
        store.close()
