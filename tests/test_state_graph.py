"""Hermetic tests for the bounded state graph projection and CLI."""
from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.identities import IdentityJar
from lasr.policy import PolicyGate
from lasr.state_graph import build_state_graph
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        self.feed: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/401":
                    payload, status = b"unauthorized", 401
                elif self.path == "/poll":
                    payload, status = json.dumps(lab.feed).encode(), 200
                else:
                    payload, status = b"hello world", 200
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


def _build_run(tmp_path):
    lab = _Lab()
    store = EventStore(tmp_path / "lasr.db")
    identities_path = tmp_path / "identities.json"
    identities_path.write_text(json.dumps({"identities": {
        "alice": {"headers": {"Authorization": "Bearer alice-token-12345"}},
    }}), encoding="utf-8")
    identities = IdentityJar.load(identities_path,
                                  jar_path=tmp_path / "jars.json")
    policy = PolicyGate({"canary": {"auth_statuses": [401]}})
    tools = ToolExecutor(store=store, run_id="stategraph01",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(lab.base),
                         identities=identities, policy=policy,
                         oob_base=lab.base)
    store.append("hunt.started", {"run_id": "stategraph01",
                                  "goal": "state graph", "target": lab.base})
    store.append("hunt.intent_created", {
        "run_id": "stategraph01", "intent_id": "i1",
        "title": "Check endpoint", "status": "pending"})
    ctx = {"role": "worker", "intent_id": "i1"}
    ok = tools.execute("http_request", {
        "method": "GET", "url": lab.base + "/ok", "identity": "alice"}, ctx)
    digest = ok["evidence_sha256"]
    tools.execute("add_note", {
        "text": "body says hello world", "kind": "fact",
        "evidence_sha256": digest, "evidence_quote": "hello world"}, ctx)
    tools.execute("record_finding", {
        "title": "Reflected text", "severity": "medium",
        "evidence_sha256": digest}, ctx)
    tools.execute("http_request", {
        "method": "GET", "url": lab.base + "/401"}, ctx)
    issued = tools.execute("oob_issue", {"label": "ssrf"}, ctx)
    lab.feed = [{"token": issued["token"], "source": "127.0.0.1"}]
    tools.execute("oob_poll", {"url": lab.base + "/poll"}, ctx)
    return lab, store, tools, digest


def test_state_graph_links_run_intent_calls_evidence_findings_oob(tmp_path):
    lab, store, tools, digest = _build_run(tmp_path)
    try:
        graph = build_state_graph(store, run_id="stategraph01")
        data = graph.to_dict()
        assert data["run_id"] == "stategraph01"
        types = set(data["counts"])
        assert {"run", "intent", "tool_call", "evidence", "fact",
                "finding", "canary", "identity", "oob_token",
                "oob_interaction", "oob_poll"} <= types, types
        assert not data["truncated"]
        edges = {(e["source"], e["target"], e["relation"])
                 for e in data["edges"]}
        assert ("run:stategraph01", "intent:i1", "has_intent") in edges
        assert ("intent:i1", f"evidence:{digest}", "bound_evidence") not in edges
        assert any(rel == "called" and src == "intent:i1"
                   for src, _dst, rel in edges)
        assert any(rel == "produced_evidence" and dst == f"evidence:{digest}"
                   for _src, dst, rel in edges)
        assert any(rel == "bound_evidence" and dst == f"evidence:{digest}"
                   for _src, dst, rel in edges)
        assert any(rel == "correlated" and src.startswith("oob_token:")
                   for src, _dst, rel in edges)
        assert any(rel == "detected_on" and dst.startswith("canary:")
                   for _src, dst, rel in edges)
        assert any(rel == "requested" and src == "identity:alice"
                   for src, _dst, rel in edges)
        assert any(rel == "polled" and dst.startswith("oob_poll:")
                   for _src, dst, rel in edges)
        assert "alice-token-12345" not in json.dumps(data)
    finally:
        store.close()
        lab.close()


def test_state_graph_bounds_and_run_filter(tmp_path):
    lab, store, tools, _digest = _build_run(tmp_path)
    try:
        store.append("hunt.tool_call", {
            "run_id": "otherrun", "tool": "http_request",
            "arguments": {"url": "http://example.test/"}, "role": "worker"})
        bounded = build_state_graph(store, run_id="stategraph01", max_nodes=3,
                                    max_edges=2)
        assert bounded.truncated
        assert len(bounded.nodes) == 3
        assert len(bounded.edges) <= 2
        for edge in bounded.edges.values():
            assert edge["source"] in bounded.nodes
            assert edge["target"] in bounded.nodes
        assert all("otherrun" not in node_id for node_id in bounded.nodes)
        empty = build_state_graph(store, run_id="missing")
        assert empty.run_id == "missing"
        assert empty.nodes == {}
    finally:
        store.close()
        lab.close()


def test_state_graph_cli_json_and_text(tmp_path):
    lab, store, tools, _digest = _build_run(tmp_path)
    db = str(tmp_path / "lasr.db")
    store.close()
    lab.close()
    out = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "state-graph", "--db", db,
         "--run-id", "stategraph01", "--json"],
        capture_output=True, text=True, check=True)
    data = json.loads(out.stdout)
    assert data["run_id"] == "stategraph01"
    assert data["counts"]["finding"] == 1
    text = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "state-graph", "--db", db,
         "--run-id", "stategraph01"],
        capture_output=True, text=True, check=True)
    assert "Nodes:" in text.stdout and "Node types:" in text.stdout

def test_state_graph_context_retrieval_spans_findings_evidence_and_assets(tmp_path):
    from lasr.state_graph import retrieve_state_graph_context

    lab, store, tools, digest = _build_run(tmp_path)
    try:
        items = retrieve_state_graph_context(
            store, "Reflected text hello endpoint", run_id="stategraph01",
            limit=20)
        assert items
        categories = {item.category for item in items}
        assert "finding" in categories and "evidence" in categories
        evidence_item = next(i for i in items if i.category == "evidence")
        assert evidence_item.provenance_refs
        assert any(item.item_id.startswith("finding:") for item in items)
        assert all(item.trust == "derived_state_graph" for item in items)
    finally:
        store.close()
        lab.close()
