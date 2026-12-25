"""Tests for the standalone GraphQL stored XSS lane.

Lab: stdlib-only GraphQL-ish server. Introspection enabled (or
disabled on request), createPost mutation stored in memory, posts
query read-back, a page rendering post body unescaped while title
and summary are escaped, deletePost cleanup. Sensitive mutations
(createOrder, deleteAccount, updatePassword) exist in the schema
and must never be invoked.
"""
from __future__ import annotations

import html
import json
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from lasr.tools_base import HuntScope
from lasr.xss_graphql import (
    GraphQLLaneConfig,
    GraphQLXssLane,
    assisted_field_path,
    build_assisted_mutation,
    build_cleanup_mutation,
    build_mutation,
    classify_mutations,
    cleanup_mutation_for,
    discover_graphql_endpoints,
    field_paths_for_mutation,
    mine_graphql_paths,
    parse_introspection,
)
from lasr.xss_scan import HttpFetcher


# ---------------------------------------------------------------------------
# Introspection fixture builders
# ---------------------------------------------------------------------------

def _t(kind, name=None, of=None):
    return {"kind": kind, "name": name, "ofType": of}


def _nn(inner):
    return _t("NON_NULL", None, inner)


def _list(inner):
    return _t("LIST", None, inner)


STR = _t("SCALAR", "String")
ID = _t("SCALAR", "ID")
INT = _t("SCALAR", "Int")
BOOL = _t("SCALAR", "Boolean")


def _arg(name, type_ref):
    return {"name": name, "type": type_ref, "defaultValue": None}


def _field(name, type_ref, args=()):
    return {"name": name, "args": list(args), "type": type_ref}


def _type(name, kind, fields=None, input_fields=None, enum_values=None):
    return {"name": name, "kind": kind, "fields": fields,
            "inputFields": input_fields,
            "enumValues": [{"name": v} for v in enum_values or []],
            "possibleTypes": None}


def lab_introspection():
    post = _t("OBJECT", "Post")
    types = [
        _type("Query", "OBJECT", fields=[
            _field("posts", _nn(_list(_nn(post)))),
            _field("post", post, [_arg("id", _nn(ID))]),
        ]),
        _type("Mutation", "OBJECT", fields=[
            _field("createPost", post,
                   [_arg("input", _nn(_t("INPUT_OBJECT",
                                          "CreatePostInput")))]),
            _field("deletePost", _nn(BOOL), [_arg("id", _nn(ID))]),
            _field("createOrder", _t("OBJECT", "Order"),
                   [_arg("input", _nn(_t("INPUT_OBJECT",
                                          "CreateOrderInput")))]),
            _field("deleteAccount", _nn(BOOL), [_arg("id", _nn(ID))]),
            _field("updatePassword", _nn(BOOL),
                   [_arg("password", _nn(STR))]),
            _field("createComment", _t("OBJECT", "Comment"),
                   [_arg("body", _nn(STR)),
                    _arg("postId", _nn(ID)),
                    _arg("visibility", _t("ENUM", "Visibility"))]),
        ]),
        _type("Post", "OBJECT", fields=[
            _field("id", _nn(ID)), _field("title", _nn(STR)),
            _field("body", _nn(STR)), _field("summary", STR),
        ]),
        _type("Comment", "OBJECT", fields=[
            _field("id", _nn(ID)), _field("body", _nn(STR)),
        ]),
        _type("Order", "OBJECT", fields=[
            _field("id", _nn(ID)), _field("note", STR),
        ]),
        _type("CreatePostInput", "INPUT_OBJECT", input_fields=[
            _arg("title", _nn(STR)), _arg("body", _nn(STR)),
            _arg("summary", STR),
        ]),
        _type("CreateOrderInput", "INPUT_OBJECT", input_fields=[
            _arg("note", STR), _arg("total", INT),
        ]),
        _type("Visibility", "ENUM", enum_values=["PUBLIC", "PRIVATE"]),
        _type("String", "SCALAR"), _type("ID", "SCALAR"),
        _type("Int", "SCALAR"), _type("Boolean", "SCALAR"),
    ]
    return {"data": {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": types,
    }}}


# ---------------------------------------------------------------------------
# Pure logic
# ---------------------------------------------------------------------------

def test_discovery_sources_order_and_same_host():
    endpoints = discover_graphql_endpoints(
        ["http://h.test/app"],
        bundle_texts=['const u="/api/graphql";'
                      'const v="https://evil.test/graphql";'
                      'const w="graphql";'],
        network_urls=["http://h.test/v1/graphql?x=1",
                      "http://h.test/api/users"],
        config_endpoints=[{"path": "/gql",
                           "render_routes": ["/posts"]}],
        api_paths=["/rest/graphql", "/api/Feedbacks"])
    by_url = {e.url: e for e in endpoints}
    assert endpoints[0].url == "http://h.test/gql"
    assert endpoints[0].source == "config"
    assert endpoints[0].render_routes == ("/posts",)
    assert by_url["http://h.test/v1/graphql"].source == "network"
    assert by_url["http://h.test/api/graphql"].source == "bundle"
    assert by_url["http://h.test/rest/graphql"].source == "api-path"
    assert by_url["http://h.test/graphql"].source == "default"
    assert not any("evil.test" in url for url in by_url)
    assert mine_graphql_paths('fetch("/graphql")') == ["/graphql"]


def test_parse_introspection_and_classification():
    schema = parse_introspection(lab_introspection())
    assert schema.enabled and schema.mutation_type == "Mutation"
    assert schema.string_input_fields("CreatePostInput") == [
        "title", "body", "summary"]
    classified = {c.mutation: c for c in classify_mutations(schema)}
    assert classified["createPost"].kind == "content"
    assert [p.parameter for p in classified["createPost"].field_paths] == [
        "createPost.input.body", "createPost.input.summary",
        "createPost.input.title"]
    assert classified["createComment"].kind == "content"
    assert classified["deletePost"].kind == "cleanup"
    assert classified["deleteAccount"].kind == "skip"
    assert classified["createOrder"].kind == "skip"
    assert classified["updatePassword"].kind == "skip"
    assert cleanup_mutation_for(schema, "createPost").name == "deletePost"
    assert cleanup_mutation_for(schema, "createComment") is None


def test_parse_introspection_disabled_recorded():
    payload = {"data": None, "errors": [
        {"message": "GraphQL introspection has been disabled"}]}
    schema = parse_introspection(payload, status=400)
    assert not schema.enabled and schema.reason == "disabled"
    assert parse_introspection({"hello": 1}).reason == "not_graphql"
    assert parse_introspection(None, status=404).reason == "http_404"


def test_build_mutation_variables_fillers_and_selection():
    schema = parse_introspection(lab_introspection())
    mutation = schema.types["Mutation"].field_named("createPost")
    paths = field_paths_for_mutation(schema, mutation)
    body_path = paths[0]
    document, variables = build_mutation(
        schema, mutation, body_path, "MARKER")
    assert document == (
        "mutation LasrPlant($input: CreatePostInput!) "
        "{ createPost(input: $input) { id } }")
    # Required title filled, optional summary omitted.
    assert variables == {"input": {"title": "lasrtest", "body": "MARKER"}}
    _doc, variables = build_mutation(
        schema, mutation, body_path, "MARKER",
        extra_variables={"input.title": "given"})
    assert variables["input"]["title"] == "given"

    comment = schema.types["Mutation"].field_named("createComment")
    comment_path = field_paths_for_mutation(schema, comment)[0]
    document, variables = build_mutation(
        schema, comment, comment_path, "MARKER")
    assert "$body: String!" in document and "$postId: ID!" in document
    assert variables == {"body": "MARKER", "postId": "1"}

    cleanup = schema.types["Mutation"].field_named("deletePost")
    document, variables = build_cleanup_mutation(schema, cleanup, "7")
    assert "deletePost(id: $id)" in document
    assert variables == {"id": "7"}


def test_assisted_field_path_rejects_sensitive():
    path = assisted_field_path({
        "mutation": "createPost", "field": "input.body",
        "input_type": "CreatePostInput",
        "cleanup_mutation": "deletePost"})
    assert path is not None and path.parameter == "createPost.input.body"
    document, variables = build_assisted_mutation(path, "MARKER")
    assert "$input: CreatePostInput!" in document
    assert variables == {"input": {"body": "MARKER"}}
    assert assisted_field_path(
        {"mutation": "createOrder", "field": "input.note"}) is None
    assert assisted_field_path(
        {"mutation": "deletePost", "field": "body"}) is None
    assert assisted_field_path(
        {"mutation": "createPost", "field": "input.password"}) is None


# ---------------------------------------------------------------------------
# Local GraphQL lab server
# ---------------------------------------------------------------------------

class _Lab:
    def __init__(self, introspection_enabled=True):
        self.posts: list[dict] = []
        self.next_id = 1
        self.mutations_seen: list[str] = []
        self.introspection_enabled = introspection_enabled
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: D102
                pass

            def _send(self, status, body, content_type):
                raw = body.encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                if urlsplit(self.path).path != "/":
                    self._send(404, "nope", "text/plain")
                    return
                chunks = ["<html><body><h1>Posts</h1>"]
                for post in lab.posts:
                    chunks.append(
                        f"<article><h2>{html.escape(post['title'])}</h2>"
                        f"<div class=body>{post['body']}</div>"
                        f"<p class=summary>"
                        f"{html.escape(post.get('summary') or '')}</p>"
                        f"</article>")
                chunks.append("</body></html>")
                self._send(200, "".join(chunks), "text/html")

            def do_POST(self):  # noqa: N802
                if urlsplit(self.path).path != "/graphql":
                    self._send(404, "nope", "text/plain")
                    return
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length) or b"{}")
                query = payload.get("query") or ""
                variables = payload.get("variables") or {}
                if "__schema" in query:
                    if not lab.introspection_enabled:
                        self._send(400, json.dumps({
                            "data": None, "errors": [{"message":
                                "GraphQL introspection has been "
                                "disabled"}]}), "application/json")
                        return
                    self._send(200, json.dumps(lab_introspection()),
                               "application/json")
                    return
                for name in ("createPost", "deletePost", "createOrder",
                             "deleteAccount", "updatePassword",
                             "createComment"):
                    if re.search(rf"\b{name}\b", query):
                        lab.mutations_seen.append(name)
                        break
                if "createPost" in query:
                    data = dict(variables.get("input") or {})
                    post = {"id": str(lab.next_id),
                            "title": data.get("title") or "",
                            "body": data.get("body") or "",
                            "summary": data.get("summary") or ""}
                    lab.next_id += 1
                    lab.posts.append(post)
                    self._send(200, json.dumps(
                        {"data": {"createPost": {"id": post["id"]}}}),
                        "application/json")
                    return
                if "deletePost" in query:
                    target = str(variables.get("id"))
                    before = len(lab.posts)
                    lab.posts = [p for p in lab.posts
                                 if p["id"] != target]
                    self._send(200, json.dumps({"data": {
                        "deletePost": len(lab.posts) < before}}),
                        "application/json")
                    return
                if re.search(r"\bposts\b", query):
                    self._send(200, json.dumps(
                        {"data": {"posts": lab.posts}}),
                        "application/json")
                    return
                self._send(200, json.dumps({"data": None, "errors": [
                    {"message": "unknown operation"}]}),
                    "application/json")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def lab():
    instance = _Lab()
    yield instance
    instance.close()


def _fetcher():
    return HttpFetcher(scope=HuntScope.build(scope=["127.0.0.1"]),
                       rate=0, max_requests=300, timeout=5)


def _page_confirmer(url, nonce):
    """Executed only when the nonce sits in a raw tag on the page."""
    with urllib.request.urlopen(url, timeout=5) as response:
        body = response.read().decode()
    executed = bool(re.search(r"<(img|svg|details|input|body)[^>]*"
                              + re.escape(nonce), body))
    return {"executed": executed, "signals": {"raw_tag": executed}}


def test_lab_e2e_confirmed_body_field_and_cleanup(lab):
    registry: list[dict] = []
    lane = GraphQLXssLane(
        GraphQLLaneConfig(
            seeds=[lab.base + "/"],
            render_urls=[lab.base + "/"],
            max_field_paths_per_mutation=1),
        fetcher=_fetcher(), confirmer=_page_confirmer,
        plant_registry=registry.append)
    findings = lane.run()
    confirmed = [f for f in findings if f["status"] == "confirmed"]
    assert len(confirmed) == 1
    finding = confirmed[0]
    assert finding["type"] == "stored-graphql"
    assert finding["location"] == "stored-graphql"
    assert finding["parameter"] == "createPost.input.body"
    assert finding["url"] == lab.base + "/graphql"
    assert finding["render_url"] == lab.base + "/"
    assert finding["render_via"] == "http-render"
    assert finding["negative_control"]["executed"] is False
    assert finding["cleanup_status"] == "cleaned"
    assert finding["graphql"]["cleanup_mutation"] == "deletePost"
    assert finding["graphql"]["introspection"] == "enabled"
    assert finding["chars"].get("<") == "raw"
    # Plants registered with the coordinator shape, then cleaned.
    # createComment is tried first and the lab rejects it (postId
    # filler has no parent post), so only its marker plant exists.
    post_plants = [p for p in registry
                   if p["field"] == "createPost.input.body"]
    assert [p["kind"] for p in post_plants] == [
        "marker", "payload", "negative-control"]
    assert all(p["cleanup_status"] == "cleaned" for p in post_plants)
    assert lab.posts == []
    # Sensitive mutations never invoked; cleanup used deletePost.
    assert "createOrder" not in lab.mutations_seen
    assert "deleteAccount" not in lab.mutations_seen
    assert "updatePassword" not in lab.mutations_seen
    assert lab.mutations_seen.count("deletePost") == 3
    assert lane.stats["graphql_introspection_enabled"] == 1
    assert lane.stats["graphql_confirmed"] == 1
    assert lane.discovery["graphql_schemas"][
        lab.base + "/graphql"]["introspection"] == "enabled"


def test_lab_escaped_summary_field_not_confirmed(lab):
    lane = GraphQLXssLane(
        GraphQLLaneConfig(seeds=[lab.base + "/"],
                          render_urls=[lab.base + "/"]),
        fetcher=_fetcher(), confirmer=_page_confirmer)
    endpoint = lane.discover()[0]
    assert endpoint.url == lab.base + "/graphql"
    schema = lane.probe_endpoint(endpoint)
    mutation = schema.types["Mutation"].field_named("createPost")
    summary_path = [p for p in field_paths_for_mutation(schema, mutation)
                    if p.leaf == "summary"][0]
    finding = lane.test_field_path(endpoint, schema, summary_path)
    assert finding is not None
    assert finding["status"] == "reflected"
    assert finding["payload"] is None
    assert finding["tier1_attempts"] == 8
    assert finding["chars"].get("<") == "encoded"
    assert finding["cleanup_status"] == "cleaned"
    assert lab.posts == []


def test_lab_introspection_disabled_no_plants_then_assisted():
    instance = _Lab(introspection_enabled=False)
    try:
        lane = GraphQLXssLane(
            GraphQLLaneConfig(seeds=[instance.base + "/"],
                              render_urls=[instance.base + "/"]),
            fetcher=_fetcher(), confirmer=_page_confirmer)
        assert lane.run() == []
        assert lane.stats["graphql_introspection_disabled"] == 1
        assert instance.posts == []
        assert instance.mutations_seen == []

        assisted = GraphQLXssLane(
            GraphQLLaneConfig(
                seeds=[instance.base + "/"],
                render_urls=[instance.base + "/"],
                config_endpoints=["/graphql"],
                config_mutations=[{
                    "mutation": "createPost", "field": "input.body",
                    "input_type": "CreatePostInput",
                    "cleanup_mutation": "deletePost"}],
                extra_variables={"input.title": "lasrtest"}),
            fetcher=_fetcher(), confirmer=_page_confirmer)
        findings = assisted.run()
        assert len(findings) == 1
        assert findings[0]["status"] == "confirmed"
        assert findings[0]["source"] == "config"
        assert findings[0]["graphql"]["assisted"] is True
        assert findings[0]["graphql"]["introspection"] == "disabled"
        # No read-back query without a schema, so cleanup is
        # attempted but unverified; the lab shows it did delete.
        assert findings[0]["cleanup_status"] == "attempted_unverified"
        assert instance.posts == []
    finally:
        instance.close()


def test_callable_fetcher_headers_and_render_checker():
    """Coordinator callbacks: callable fetcher, headers, render hook."""
    calls: list[dict] = []
    stored: list[str] = []

    def fetcher(url, payload, identity=None, headers=None):
        calls.append({"url": url, "payload": payload,
                      "identity": identity, "headers": headers})
        query = payload["query"]
        if "__schema" in query:
            return 200, lab_introspection(), ""
        if "createPost" in query:
            stored.append(payload["variables"]["input"]["body"])
            return {"data": {"createPost": {"id": "9"}}}
        if "deletePost" in query:
            stored.clear()
            return {"data": {"deletePost": True}}
        if "posts" in query:
            return {"data": {"posts": [
                {"id": "9", "body": value} for value in stored]}}
        return {"data": None, "errors": [{"message": "nope"}]}

    def render_checker(marker, endpoint, field_path, render_urls):
        if any(marker in value for value in stored):
            return "http://h.test/#/posts", "spa-route"
        return None

    def confirm_render(render_url, nonce):
        return {"executed": any(nonce in value for value in stored)}

    lane = GraphQLXssLane(
        GraphQLLaneConfig(seeds=["http://h.test/"],
                          max_field_paths_per_mutation=1),
        fetcher=fetcher, confirm_render=confirm_render,
        render_checker=render_checker,
        headers_provider=lambda label: {"X-Test-Identity": label or ""})
    findings = lane.run()
    assert len(findings) == 1
    assert findings[0]["status"] == "confirmed"
    assert findings[0]["render_via"] == "spa-route"
    assert findings[0]["cleanup_status"] == "cleaned"
    plant_calls = [c for c in calls
                   if "createPost" in c["payload"]["query"]]
    assert plant_calls and all(
        c["identity"] == "A" for c in plant_calls)
    assert all(c["headers"] == {"X-Test-Identity": "A"}
               for c in plant_calls)
