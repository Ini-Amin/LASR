"""Unit & MCP tests for OpenAPI/Swagger schema_auditor, JS multi-chunk/sourcemap,
adaptive per-host pacer, and platform-formatted poc_packager.
"""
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
from lasr.js_analyzer import analyze_js_chunks, analyze_js_source
from lasr.network_guard import NetworkGuard
from lasr.poc_packager import package_triager_submission
from lasr.schema_auditor import (
    SchemaAuditError,
    audit_openapi_spec,
    cmd_schema_audit,
    diff_spec_vs_coverage,
    generate_probe_recipes,
    parse_openapi_spec,
)
from lasr.store import EventStore

_SAMPLE_OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Orders API", "version": "1.0"},
    "servers": [{"url": "https://api.example.invalid"}],
    "security": [{"bearerAuth": []}],
    "paths": {
        "/v1/orders/{order_id}": {
            "get": {
                "operationId": "getOrder",
                "tags": ["orders"],
                "parameters": [
                    {"name": "order_id", "in": "path", "required": True},
                    {"name": "expand", "in": "query"},
                ],
            }
        },
        "/v1/orders": {
            "post": {
                "operationId": "createOrder",
                "security": [],
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "sku": {"type": "string"},
                                    "qty": {"type": "integer"},
                                },
                            }
                        }
                    }
                },
            }
        },
    },
}


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def test_parse_diff_and_generate_recipes_from_openapi(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    parsed = parse_openapi_spec(_SAMPLE_OPENAPI)
    assert parsed["spec_version"] == "3.0.3"
    assert parsed["operation_count"] == 2

    diff = diff_spec_vs_coverage(
        parsed,
        measured_coverage=[
            {"method": "GET", "host": "api.example.invalid", "path": "/v1/orders/123", "http_status": 200},
            {"method": "POST", "host": "api.example.invalid", "path": "/v1/internal/debug", "http_status": 200},
        ],
    )
    assert diff["documented_count"] == 2
    assert diff["covered_count"] == 1
    assert diff["coverage_pct"] == 50.0
    assert diff["uncovered_count"] == 1
    assert diff["uncovered_operations"][0]["operation_id"] == "createOrder"
    assert diff["shadow_endpoint_count"] == 1
    assert diff["shadow_endpoints"][0]["path"] == "/v1/internal/debug"
    assert diff["unauthenticated_mutating_count"] == 1

    recipes = generate_probe_recipes(parsed, session_id="alice")
    assert recipes["batch_count"] == 1
    assert recipes["total_steps"] == 2
    steps = recipes["batches"][0]["steps"]
    assert steps[0]["url"].startswith("https://api.example.invalid/v1/orders/{{order_id}}")
    assert steps[1]["json_body"] == {"sku": "sample", "qty": 1}

    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(json.dumps(_SAMPLE_OPENAPI), encoding="utf-8")
    out_recipe = tmp_path / "recipe.json"
    parser = build_parser()
    args = parser.parse_args([
        "schema-audit", "--file", str(spec_file),
        "--out-recipe", str(out_recipe), "--json",
    ])
    cmd_schema_audit(args)
    out = json.loads(capsys.readouterr().out)
    assert out["operation_count"] == 2
    assert out_recipe.is_file()

    with pytest.raises(SchemaAuditError):
        audit_openapi_spec()


def test_js_analyzer_merge_check_chunks_and_sourcemaps() -> None:
    unsafe_js = (
        "function merge(dst, src) {\n"
        "  for (const k in src) {\n"
        "    dst[k] = src[k];\n"
        "  }\n"
        "}\n"
        "const act = createServerReference('0123456789abcdef0123456789abcdef01234567');\n"
    )
    safe_js = (
        "function safeMerge(dst, src) {\n"
        "  for (const k in src) {\n"
        "    if (k === '__proto__' || k === 'constructor') continue;\n"
        "    dst[k] = src[k];\n"
        "  }\n"
        "}\n"
    )
    res_unsafe = analyze_js_source(unsafe_js, source_name="merge.js")
    assert any(f["check"] == "unsafe_object_merge" for f in res_unsafe["findings"])
    assert "0123456789abcdef0123456789abcdef01234567" in res_unsafe["inventory"]["next_actions"]

    res_safe = analyze_js_source(safe_js, source_name="safe.js")
    assert not any(f["check"] == "unsafe_object_merge" for f in res_safe["findings"])

    class BundleHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                self._send(200, b'<html><script src="/static/chunk-1.js"></script></html>', "text/html")
            elif self.path == "/static/chunk-1.js":
                js = (
                    "export async function load(id){ return fetch(`/api/users/${id}/doc`); }\n"
                    "//# sourceMappingURL=chunk-1.js.map\n"
                ).encode("utf-8")
                self._send(200, js, "application/javascript")
            elif self.path == "/static/chunk-1.js.map":
                smap = json.dumps({
                    "version": 3,
                    "sources": ["src/users.ts"],
                    "sourcesContent": [
                        "window.addEventListener('message', (e) => { document.body.innerHTML = e.data; });"
                    ],
                }).encode("utf-8")
                self._send(200, smap, "application/json")
            else:
                self._send(404, b"not found", "text/plain")

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), BundleHandler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        report = analyze_js_chunks(
            url=f"http://127.0.0.1:{port}/",
            run_scope=[f"http://127.0.0.1:{port}"],
            network_guard=NetworkGuard(allow_private=True),
        )
        assert report["chunks_analyzed"] == 2
        assert report["sourcemap_count"] == 1
        checks = {f["check"] for f in report["findings"]}
        assert "dynamic_fetch_path_template" in checks
        assert "exposed_source_map" in checks
        assert "postmessage_missing_origin_check" in checks
    finally:
        srv.shutdown()
        srv.server_close()


def test_adaptive_pacer_and_platform_poc_packager(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    calls = [0]

    class RateHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            calls[0] += 1
            if calls[0] == 1:
                body = b'{"error":"slow down"}'
                self.send_response(429)
                self.send_header("Retry-After", "0")
            else:
                body = b'{"ok":true}'
                self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), RateHandler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    store = EventStore(str(tmp_path / "pacer.db"))
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(adapter, coordinator_token="coord-p")
        base = f"http://127.0.0.1:{port}"
        adapter.create_run(run_id="r-pace", target=base, scope=[base])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "r-pace", "intent_id": "i-1",
            "idempotency_key": "task-pace-1", "target": base, "scope": [base],
            "objective": "check rate telemetry and schema",
            "constraints": ["local"], "budget": {"minutes": 5, "tool_calls": 20, "tokens": None},
            "evidence_required": ["response"], "lease_seconds": 60,
        })
        tok = adapter.claim(
            run_id="r-pace", intent_id="i-1", worker_id="w1",
            idempotency_key="claim-pace-1",
        )["claim_token"]

        obs1 = adapter.observe_http(
            run_id="r-pace", intent_id="i-1", worker_id="w1", claim_token=tok,
            url=f"{base}/v1/orders/1", retries=0,
        )
        assert obs1["http_status"] == 429
        assert obs1["rate_limited"] is True

        obs2 = adapter.observe_http(
            run_id="r-pace", intent_id="i-1", worker_id="w1", claim_token=tok,
            url=f"{base}/v1/orders/2", retries=0,
        )
        assert obs2["http_status"] == 200
        assert obs2["rate_limited"] is False

        st = adapter.status("r-pace")
        assert st["measured_usage"]["rate_limited_count"] == 1

        # Test MCP audit_schema offline against run's measured_coverage
        resp = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "audit_schema",
                "arguments": {"run_id": "r-pace", "spec": _SAMPLE_OPENAPI},
            },
        })
        assert resp is not None
        sc = resp["result"]["structuredContent"]
        assert sc["ok"] is True
        assert sc["coverage_diff"]["covered_count"] == 1

        # Platform-formatted PoC submission check (empty + HackerOne header)
        pkg = package_triager_submission(store, "r-pace", platform="hackerone")
        assert pkg["platform"] == "hackerone"
        assert "HackerOne Submission Draft" in pkg["markdown"]
    finally:
        store.close()
        srv.shutdown()
        srv.server_close()
