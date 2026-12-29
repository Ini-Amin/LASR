"""Tests for executable playbooks, templates, and attack-chain graphs."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.pacing import ProgramGuidelines
from lasr.playbooks import (AttackChainGraph, Playbook, PlaybookRunner,
                            PlaybookStep, builtin_playbooks,
                            derive_attack_chains, resolve_template)
from lasr.policy import PolicyGate
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        self.seen: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.seen.append({"path": self.path,
                                 "headers": dict(self.headers)})
                if "lasr_probe=" in self.path:
                    marker = self.path.split("lasr_probe=", 1)[-1]
                    payload = f"<html>{marker}</html>".encode()
                else:
                    payload = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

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
        store=store or EventStore(tmp_path / "lasr.db"), run_id="play",
        workspace=tmp_path / "ws", scope=HuntScope.build(base + "/"),
        policy=policy,
        pacing_guidelines=ProgramGuidelines(
            max_rps=100.0, burst=100, min_delay_ms=0.0,
            max_retries=0, pause_on_block=False, block_threshold=99))


def test_builtin_playbooks_are_deterministic_and_resolve_templates():
    books = builtin_playbooks()
    assert list(books) == sorted(books)
    assert set(books) == {
        "auth-baseline", "access-control-compare", "injection-differential",
        "xss-reflection", "ssrf-callback", "misconfig-headers",
        "waf-parser-differential", "ssti-engine-fingerprint"}
    context = {
        "url": "http://example.test/api", "identity": "alice",
        "marker": "lasr-marker",
        "params": {"callback_url": "http://cb.test/hit"},
        "prev": {"status": 200, "evidence_sha256": "abc123"},
    }
    for name in sorted(books):
        book = books[name]
        assert book.steps, name
        assert book.vuln_class in {
            "auth", "access_control", "injection", "xss", "ssrf",
            "misconfig"}
        for step in book.steps:
            resolved = resolve_template(step.args_template, context)
            blob = json.dumps(resolved, sort_keys=True)
            assert "{{" not in blob and "}}" not in blob, (name, step.step_id)
            if step.stop_if is not None:
                condition = resolve_template(step.stop_if, context)
                assert "{{" not in json.dumps(condition)
    assert resolve_template("{{prev.status}}", context) == 200
    assert resolve_template("status={{prev.status}}", context) == "status=200"
    assert resolve_template(
        "{{prev.evidence_sha256}}", context) == "abc123"
    assert resolve_template("{{url}}?q={{marker}}", context) == (
        "http://example.test/api?q=lasr-marker")
    assert resolve_template("{{params.missing}}", context) == ""


def test_run_playbook_stops_conditionally_records_events_and_dry_run(
        tmp_path):
    lab = _Lab()
    try:
        store = EventStore(tmp_path / "lasr.db")
        tools = _tools(tmp_path, lab.base, store=store)
        book = Playbook(
            name="custom-stop", title="Stop on reflection",
            vuln_class="xss", description="test",
            steps=(
                PlaybookStep("first", "http_request", {
                    "method": "GET", "url": "{{url}}",
                    "headers": {"X-Prev": "{{prev.status}}",
                                "X-Url": "{{url}}"}}),
                PlaybookStep("second", "http_request", {
                    "method": "GET",
                    "url": "{{url}}/reflect?lasr_probe={{marker}}"},
                    stop_if={"contains": "{{marker}}"}),
                PlaybookStep("third", "http_request", {
                    "method": "GET", "url": "{{url}}/after"}),
            ))
        runner = PlaybookRunner(tools, store, "play")
        before = len(lab.seen)
        result = runner.run(book, url=lab.base + "/api", identity="",
                            params={"marker": "MARK-123"})
        assert result["stopped"] is True
        assert result["stop_step"] == "second"
        assert result["steps_run"] == 2
        assert len(lab.seen) - before == 2
        assert lab.seen[-1]["path"] == "/api/reflect?lasr_probe=MARK-123"
        types = [event.event_type for event in store.events_by_type(
            ["playbook.started", "playbook.step", "playbook.completed"])]
        assert types == ["playbook.started", "playbook.step",
                         "playbook.step", "playbook.completed"]

        prev_book = Playbook(
            name="prev-template", title="Prev template", vuln_class="recon",
            description="test",
            steps=(
                PlaybookStep("one", "http_request", {
                    "method": "GET", "url": "{{url}}"}),
                PlaybookStep("two", "http_request", {
                    "method": "GET", "url": "{{url}}/next",
                    "headers": {"X-Prev-Status": "{{prev.status}}",
                                "X-Prev-Sha": "{{prev.evidence_sha256}}"}}),
            ))
        before = len(lab.seen)
        prev_result = runner.run(prev_book, url=lab.base + "/api")
        assert prev_result["steps_run"] == 2
        sha = prev_result["steps"][0]["evidence_sha256"]
        assert sha
        last_headers = lab.seen[-1]["headers"]
        assert last_headers["X-Prev-Status"] == "200"
        assert last_headers["X-Prev-Sha"] == sha
        assert len(lab.seen) - before == 2

        dry = runner.run(prev_book, url=lab.base + "/api", dry_run=True)
        assert len(lab.seen) - before == 2
        assert dry["dry_run"] is True
        assert all(step["dry_run"] for step in dry["steps"])
        assert dry["steps"][0]["resolved_args"]["url"] == lab.base + "/api"

        listed = tools.execute("list_playbooks", {}, {"role": "worker"})
        assert listed["count"] == 8
        assert [item["name"] for item in listed["playbooks"]] == sorted(
            item["name"] for item in listed["playbooks"])
        xss = tools.execute("run_playbook", {
            "name": "xss-reflection", "url": lab.base + "/api",
            "params": {"marker": "TOOL-MARK"}}, {"role": "worker"})
        assert xss["stopped"] is True
        assert xss["steps_run"] == 1
        assert "TOOL-MARK" in lab.seen[-1]["path"]
        assert xss["steps"][0]["status"] == 200
        tools.store.close()
    finally:
        lab.close()


def test_playbook_gate_scope_and_policy_count_apply_to_inner_steps(
        tmp_path):
    lab = _Lab()
    try:
        out_tools = _tools(tmp_path, "http://other.test/")
        denied = out_tools.execute("run_playbook", {
            "name": "auth-baseline", "url": lab.base + "/api"},
            {"role": "worker"})
        assert denied["error"] == "out_of_scope"
        out_tools.store.close()

        store = EventStore(tmp_path / "policy.db")
        policy = PolicyGate({"http": {"max_requests_total": 1}})
        tools = _tools(tmp_path / "policy", lab.base, store=store,
                       policy=policy)
        result = tools.execute("run_playbook", {
            "name": "auth-baseline", "url": lab.base + "/api"},
            {"role": "worker"})
        assert result["steps_run"] == 2
        assert result["steps"][0]["status"] == 200
        assert result["steps"][1]["error"] == "policy_denied"
        assert policy.stats()["total"] == 1
        tools.store.close()
    finally:
        lab.close()


def test_attack_chains_are_deterministic_and_surface_escalation(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    run_id = "chain"
    host = "example.test"
    store.append("surface.inventory", {
        "run_id": run_id, "url": "http://example.test/api/items",
        "status": 200, "document": "openapi", "source": "openapi",
        "evidence_sha256": "ev-surface",
        "hosts": [host],
        "endpoints": [{
            "method": "GET", "host": host, "path": "/api/items",
            "params": [{"name": "id", "location": "query"}],
            "source": "openapi"}],
        "counts": {"hosts": 1, "endpoints": 1, "params": 1}})
    store.append("hunt.fact", {
        "run_id": run_id, "id": "fact-1", "source": "recon",
        "text": "recon discovered endpoint /api/items",
        "evidence_sha256": "ev-fact"})
    store.append("hunt.finding", {
        "run_id": run_id, "id": "find-1", "title": "Verbose error leak",
        "description": "stack trace disclosure at http://example.test/api/items",
        "verification_method": "response comparison", "severity": "low",
        "status": "confirmed", "evidence_sha256": "ev-f1"})
    store.append("hunt.finding", {
        "run_id": run_id, "id": "find-2", "title": "SQL injection",
        "description": "injection in id parameter at http://example.test/api/items",
        "verification_method": "time differential", "severity": "high",
        "status": "confirmed", "evidence_sha256": "ev-f2"})
    store.append("playbook.completed", {
        "run_id": run_id, "playbook": "injection-differential",
        "vuln_class": "injection", "url": "http://example.test/api/items",
        "steps_run": 2, "stopped": False, "dry_run": False,
        "evidence_hashes": ["ev-p1"]})
    first = derive_attack_chains(store, run_id)
    second = derive_attack_chains(store, run_id)
    assert first == second
    node_ids = {node["id"] for node in first["nodes"]}
    assert "endpoint:GET example.test/api/items" in node_ids
    assert "finding:find-1" in node_ids
    assert "finding:find-2" in node_ids
    assert first["count"] == len(first["chains"]) >= 1
    relations = {edge["relation"] for edge in first["edges"]}
    assert {"shares_endpoint", "escalates_to"} <= relations
    escalation = [edge for edge in first["edges"]
                  if edge["relation"] == "escalates_to"]
    assert any(edge["attributes"]["from_class"] == "info_disclosure"
               and edge["attributes"]["to_class"] == "injection"
               for edge in escalation)
    graph = AttackChainGraph.from_store(store, run_id)
    assert graph.summary["chains"] == first["count"]
    assert graph.to_dict()["nodes"] == first["nodes"]

    tools = ToolExecutor(
        store=store, run_id=run_id, workspace=tmp_path / "ws",
        scope=HuntScope.build("http://example.test/"),
        pacing_guidelines=ProgramGuidelines(
            max_rps=100.0, burst=100, min_delay_ms=0.0,
            max_retries=0, pause_on_block=False, block_threshold=99))
    tool_result = tools.execute("attack_chain", {}, {"role": "worker"})
    assert tool_result["count"] == first["count"]
    assert tool_result["summary"] == first["summary"]
    tools.store.close()
