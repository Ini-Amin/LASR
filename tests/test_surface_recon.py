"""Tests for deterministic recon parsers and surface graph integration."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.coverage import analyze_hunt
from lasr.pacing import ProgramGuidelines
from lasr.policy import PolicyGate
from lasr.store import EventStore
from lasr.surface import (SurfaceGraph, parse_graphql_introspection,
                          parse_js, parse_openapi, parse_robots,
                          parse_sitemap, parse_response, project_surface,
                          recon_probe_targets)
from lasr.tools import HuntScope, ToolExecutor


def test_parsers_are_deterministic_and_deduplicated():
    base = "http://example.test/"
    robots = parse_robots(base, """
    User-agent: *
    Disallow: /admin
    Disallow: /admin
    Allow: /api/*.json$
    Sitemap: http://example.test/sitemap.xml
    """)
    assert robots["document"] == "robots"
    paths = [(item["method"], item["path"]) for item in robots["endpoints"]]
    assert ("GET", "/admin") in paths
    assert paths.count(("GET", "/admin")) == 1
    assert ("GET", "/api/.json") in paths
    again = parse_robots(base, """
    User-agent: *
    Disallow: /admin
    Disallow: /admin
    Allow: /api/*.json$
    Sitemap: http://example.test/sitemap.xml
    """)
    assert robots == again

    sitemap_xml = """<?xml version="1.0"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>http://example.test/items?id=1</loc></url>
      <url><loc>http://example.test/items?id=1</loc></url>
      <url><loc>/about</loc></url>
    </urlset>"""
    sitemap = parse_sitemap(base, sitemap_xml)
    rows = [(e["method"], e["host"], e["path"]) for e in sitemap["endpoints"]]
    assert rows == [("GET", "example.test", "/about"),
                    ("GET", "example.test", "/items")]
    item = [e for e in sitemap["endpoints"] if e["path"] == "/items"][0]
    assert item["params"] == [{"name": "id", "location": "query"}]
    assert parse_sitemap(base, sitemap_xml) == sitemap

    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "/api/v1"}],
        "paths": {
            "/items/{id}": {
                "get": {"parameters": [{"name": "id", "in": "path"}]},
                "post": {"requestBody": {"content": {"application/json": {
                    "schema": {"properties": {"name": {"type": "string"}}}}}}},
            },
            "/health": {"get": {}},
        },
    }
    openapi = parse_openapi(base, json.dumps(spec))
    rows = [(e["method"], e["path"]) for e in openapi["endpoints"]]
    assert rows == [("GET", "/api/v1/health"),
                    ("GET", "/api/v1/items/{id}"),
                    ("POST", "/api/v1/items/{id}")]
    detail = [e for e in openapi["endpoints"]
              if e["path"] == "/api/v1/items/{id}"]
    get_params = {p["name"]: p["location"] for p in detail[0]["params"]}
    post_params = {p["name"]: p["location"] for p in detail[1]["params"]}
    assert get_params["id"] == "path"
    assert post_params["name"] == "body"
    assert parse_openapi(base, json.dumps(spec)) == openapi

    introspection = {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "types": [
            {"name": "Query", "kind": "OBJECT",
             "fields": [{"name": "item"}, {"name": "items"}]},
            {"name": "Mutation", "kind": "OBJECT",
             "fields": [{"name": "createItem"}]},
        ]}}}
    graphql = parse_graphql_introspection("http://example.test/graphql",
                                         introspection)
    endpoint = graphql["endpoints"][0]
    assert endpoint["method"] == "POST"
    assert endpoint["path"] == "/graphql"
    assert {(p["name"], p["location"]) for p in endpoint["params"]} == {
        ("item", "query"), ("items", "query"),
        ("createItem", "mutation")}
    assert parse_graphql_introspection(
        "http://example.test/graphql", introspection) == graphql

    js = parse_js("http://example.test/static/app.js", """
        const a = fetch("/api/items");
        const b = fetch("/api/items");
        const c = `/api/items/${id}?expand=1`;
        const d = "https://cdn.example.test/lib.js";
        const e = "https://api.example.test/v2/users?active=1";
        const f = "/assets/logo.png";
    """)
    js_paths = [(e["host"], e["path"]) for e in js["endpoints"]]
    assert ("example.test", "/api/items") in js_paths
    assert ("example.test", "/api/items/{param}") in js_paths
    assert ("api.example.test", "/v2/users") in js_paths
    assert ("cdn.example.test", "/lib.js") not in js_paths
    assert ("example.test", "/assets/logo.png") not in js_paths
    assert parse_js("http://example.test/static/app.js", """
        const a = fetch("/api/items");
        const b = fetch("/api/items");
        const c = `/api/items/${id}?expand=1`;
        const d = "https://cdn.example.test/lib.js";
        const e = "https://api.example.test/v2/users?active=1";
        const f = "/assets/logo.png";
    """) == js


def test_surface_graph_merges_and_projects_deterministically():
    graph = SurfaceGraph()
    graph.merge_inventory(parse_robots(
        "http://example.test/", "Disallow: /admin\nDisallow: /login"))
    graph.merge_inventory(parse_robots(
        "http://example.test/", "Disallow: /login"))
    snapshot = graph.to_dict()
    assert snapshot["counts"]["endpoints"] == 2
    assert snapshot["endpoint_rows"] == [
        "GET example.test/admin", "GET example.test/login"]
    assert SurfaceGraph().merge_inventory(snapshot).to_dict() == snapshot


class _Lab:
    def __init__(self):
        self.seen: list[str] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, content_type: str, body: str):
                payload = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):  # noqa: N802
                lab.seen.append("GET " + self.path)
                if self.path == "/robots.txt":
                    self._send(200, "text/plain",
                               "User-agent: *\nDisallow: /admin\n")
                elif self.path == "/sitemap.xml":
                    self._send(200, "application/xml",
                               "<urlset><url><loc>/items?id=1</loc></url></urlset>")
                elif self.path == "/openapi.json":
                    self._send(200, "application/json", json.dumps({
                        "openapi": "3.0.0",
                        "paths": {"/api/items": {"get": {}}},
                    }))
                elif self.path == "/swagger.json":
                    self._send(404, "application/json", "{}")
                elif self.path == "/.well-known/openapi.json":
                    self._send(404, "application/json", "{}")
                elif self.path == "/app.js":
                    self._send(200, "application/javascript",
                               'fetch("/api/items"); fetch("/api/items");')
                else:
                    self._send(404, "text/plain", "nope")

            def do_POST(self):  # noqa: N802
                lab.seen.append("POST " + self.path)
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                if self.path == "/graphql":
                    self._send(200, "application/json", json.dumps({
                        "data": {"__schema": {
                            "queryType": {"name": "Query"},
                            "types": [{"name": "Query", "kind": "OBJECT",
                                       "fields": [{"name": "items"}]}],
                        }}}))
                else:
                    self._send(404, "application/json", "{}")

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _tools(tmp_path, base, store=None, policy=None):
    return ToolExecutor(
        store=store or EventStore(tmp_path / "lasr.db"), run_id="surface",
        workspace=tmp_path / "ws", scope=HuntScope.build(base + "/"),
        policy=policy,
        pacing_guidelines=ProgramGuidelines(
            max_rps=100.0, burst=100, min_delay_ms=0.0,
            max_retries=0, pause_on_block=False, block_threshold=99))


def test_http_auto_ingest_and_recon_surface_discovery(tmp_path):
    lab = _Lab()
    try:
        store = EventStore(tmp_path / "lasr.db")
        tools = _tools(tmp_path, lab.base, store=store)
        direct = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/robots.txt"},
            {"role": "worker"})
        assert direct["status"] == 200
        assert direct["_surface"]["document"] == "robots"
        events = store.events_by_type("surface.inventory")
        assert len(events) == 1
        assert events[0].payload["endpoints"][0]["path"] == "/admin"
        recon = tools.execute("recon_surface", {
            "url": lab.base + "/"}, {"role": "worker"})
        assert recon["counts"]["endpoints"] >= 3, recon
        rows = set(recon["endpoint_rows"])
        host = lab.base.split("//", 1)[1]
        assert f"GET {host}/admin" in rows
        assert f"POST {host}/graphql" in rows
        assert f"GET {host}/api/items" in rows
        assert len(recon["probes"]) == 6
        graph = project_surface(store, "surface")
        assert f"GET {host}/admin" in graph.endpoint_rows()
        analysis = analyze_hunt(store, "surface")
        endpoint_rows = {
            node["attributes"]["row"]
            for node in analysis.asset_graph.nodes_of_type("endpoint")}
        assert f"GET {host}/admin" in endpoint_rows
        assert f"POST {host}/graphql" in endpoint_rows
        assert "GET " + host + "/items" in analysis.matrix.rows
        tools.store.close()
    finally:
        lab.close()


def test_recon_surface_respects_scope_and_policy(tmp_path):
    lab = _Lab()
    try:
        out_tools = _tools(tmp_path, "http://other.test/")
        denied = out_tools.execute("recon_surface", {
            "url": lab.base + "/"}, {"role": "worker"})
        assert denied["error"] == "out_of_scope"
        assert not out_tools.store.events_by_type("surface.inventory")
        out_tools.store.close()

        store = EventStore(tmp_path / "lasr-policy.db")
        policy = PolicyGate({"http": {"max_requests_total": 2}})
        tools = _tools(tmp_path / "policy", lab.base, store=store,
                       policy=policy)
        limited = tools.execute("recon_surface", {
            "url": lab.base + "/"}, {"role": "worker"})
        assert limited["counts"]["endpoints"] >= 1
        assert len(lab.seen) >= 2
        assert policy.stats()["total"] == 2
        assert not tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/ok"},
            {"role": "worker"}).get("status")
        tools.store.close()
    finally:
        lab.close()


def test_probe_targets_bounded_and_parse_response_filters_status():
    targets = recon_probe_targets("http://example.test/base")
    assert [t["purpose"] for t in targets] == [
        "robots", "sitemap", "openapi", "swagger",
        "well_known_openapi", "graphql_introspection"]
    assert [t["method"] for t in targets][-1] == "POST"
    assert all(t["url"].startswith("http://example.test/") for t in targets)
    blocked = parse_response("http://example.test/robots.txt", 403,
                             {"Content-Type": "text/plain"},
                             "Disallow: /admin")
    assert blocked["endpoints"] == []
    assert blocked["recognized"] is False
