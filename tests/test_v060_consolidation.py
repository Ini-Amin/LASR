"""End-to-end & unit tests for LASR v0.6.0 consolidation features:
- GraphQL operational compliance auditor (CLI + direct + MCP)
- Shared-cache & unkeyed forwarding-header auditor (CLI + direct + MCP)
- lasr doctor v0.6.0 harness_mcp & hunter_skill checks
- Grouped CLI help coverage for graphql-audit & cache-audit
"""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
import urllib.parse
from typing import Any

import pytest

from lasr import __version__
from lasr.cli import build_parser
from lasr.cli_ux import collect_doctor_report, format_grouped_root_help
from lasr.edge_verifier import (
    audit_cache_headers,
    audit_graphql_endpoint,
    cmd_cache_audit,
    cmd_graphql_audit,
)
from lasr.network_guard import NetworkGuard


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_edge_lab() -> tuple[_ThreadedHTTPServer, int]:
    cache_store: dict[str, tuple[bytes, dict[str, str]]] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json",
                  extra: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if extra:
                for k, v in extra.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            split = urllib.parse.urlsplit(self.path)
            if split.path == "/graphql":
                self._send(200, json.dumps({"data": {"__typename": "Query"}}).encode())
                return
            if split.path == "/cached-page":
                key = self.path
                if key in cache_store:
                    body, hdrs = cache_store[key]
                    self._send(200, body, "text/html", {**hdrs, "X-Cache": "HIT", "Age": "12"})
                    return
                xfh = self.headers.get("X-Forwarded-Host") or "origin.example"
                body = f'<html><link href="https://{xfh}/app.js"></html>'.encode()
                hdrs = {"Cache-Control": "public, max-age=60"}
                cache_store[key] = (body, hdrs)
                self._send(200, body, "text/html", {**hdrs, "X-Cache": "MISS"})
                return
            self._send(404, b'{"error":"not_found"}')

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if self.path != "/graphql":
                self._send(404, b'{"error":"not_found"}')
                return
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, list):
                self._send(200, json.dumps([
                    {"data": {"__typename": "Query"}} for _ in parsed
                ]).encode())
                return
            query = str(parsed.get("query") or "")
            if "__schema" in query:
                self._send(200, json.dumps({
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query"},
                            "mutationType": {"name": "Mutation"},
                        }
                    }
                }).encode())
                return
            if "__typename_lasr_probe" in query:
                self._send(400, json.dumps({
                    "errors": [{"message": 'Cannot query field "__typename_lasr_probe". Did you mean "__typename"?'}]
                }).encode())
                return
            if "a1:" in query and "a2:" in query:
                self._send(200, json.dumps({
                    "data": {"a1": "Query", "a2": "Query"}
                }).encode())
                return
            self._send(200, json.dumps({"data": {"__typename": "Query"}}).encode())

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


@pytest.fixture()
def edge_lab():
    srv, port = _start_edge_lab()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


def test_graphql_and_cache_auditors_direct_and_cli(edge_lab, capsys):
    base_url, port = edge_lab
    scope = [f"http://127.0.0.1:{port}"]
    guard = NetworkGuard(allow_private=True)

    gql = audit_graphql_endpoint(
        url=f"{base_url}/graphql",
        run_scope=scope,
        network_guard=guard,
    )
    gql_checks = {f["check"] for f in gql["findings"]}
    assert {
        "graphql_introspection_enabled",
        "graphql_field_suggestions_enabled",
        "graphql_array_batching_enabled",
        "graphql_aliases_enabled",
        "graphql_get_queries_enabled",
    } <= gql_checks

    cache = audit_cache_headers(
        url=f"{base_url}/cached-page",
        run_scope=scope,
        network_guard=guard,
    )
    assert cache["shared_cache_detected"] is True
    assert any(f["check"] == "cache_unkeyed_header_persisted" for f in cache["findings"])

    parser = build_parser()
    g_args = parser.parse_args([
        "graphql-audit", "--url", f"{base_url}/graphql", "--allow-private", "--json",
    ])
    cmd_graphql_audit(g_args)
    g_out = json.loads(capsys.readouterr().out)
    assert g_out["finding_count"] >= 5

    c_args = parser.parse_args([
        "cache-audit", "--url", f"{base_url}/cached-page", "--allow-private", "--json",
    ])
    cmd_cache_audit(c_args)
    c_out = json.loads(capsys.readouterr().out)
    assert c_out["shared_cache_detected"] is True
    assert c_out["finding_count"] >= 1


def test_v060_version_doctor_and_grouped_help():
    assert __version__ == "0.7.0"
    report = collect_doctor_report()
    assert report["version"] == "0.7.0"
    by_id = {c["id"]: c for c in report["checks"]}
    assert "harness_mcp" in by_id
    assert "58 tools" in by_id["harness_mcp"]["detail"]
    if "hunter_skill" in by_id:
        assert by_id["hunter_skill"]["status"] == "ok"

    parser = build_parser()
    help_text = format_grouped_root_help(parser, color=False)
    for cmd in (
        "graphql-audit", "cache-audit", "js-audit", "probe-recipe",
        "correlate-leads", "schema-audit", "compliance-audit",
        "hygiene-audit", "source-audit",
    ):
        assert cmd in help_text
    assert "\nOther:\n" not in help_text
