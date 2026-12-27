"""Hermetic tests for dual asset/exploration graphs and the coverage matrix."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.coverage import (TEST_CLASSES, analyze_hunt, classify_text,
                           endpoint_key, format_matrix, parse_tool_assets)
from lasr.engine import HuntConfig
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine


def test_classify_text_and_parse_tool_assets():
    assert classify_text("check login session token") == ["auth"]
    assert classify_text("IDOR on profile ownership") == ["access_control"]
    assert classify_text("SQL injection in search") == ["injection"]
    assert classify_text("nothing recognizable") == ["other"]
    http = parse_tool_assets("http_request", {
        "method": "POST",
        "url": "http://127.0.0.1:9000/login?next=/home",
        "body": '{"user": "a", "pass": "b"}'})
    assert http == [{
        "kind": "endpoint", "host": "127.0.0.1:9000", "method": "POST",
        "path": "/login",
        "params": [("next", "query"), ("user", "body"), ("pass", "body")],
        "url": "http://127.0.0.1:9000/login?next=/home"}]
    shell = parse_tool_assets("shell", {
        "command": "curl -s 'http://127.0.0.1:9000/a?x=1' && wget http://127.0.0.1:9000/b"})
    assert [(a["host"], a["path"]) for a in shell] == [
        ("127.0.0.1:9000", "/a"), ("127.0.0.1:9000", "/b")]
    assert parse_tool_assets("read_file", {"path": "notes.txt"}) == [
        {"kind": "file", "path": "notes.txt"}]
    assert parse_tool_assets("http_request", {"url": "not a url"}) == []
    assert endpoint_key("127.0.0.1:9", "get", "/x") == "GET 127.0.0.1:9/x"


def _append(store, event_type, **payload):
    store.append(event_type, payload)


def test_analyze_hunt_builds_dual_graphs_and_matrix(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    base = "http://127.0.0.1:9"
    sha_a, sha_b = "a" * 64, "b" * 64
    _append(store, "hunt.started", run_id="r1", goal="test auth and injection",
            target=base + "/", scope=["127.0.0.1:9"])
    _append(store, "hunt.intent_created", run_id="r1", role="planner",
            id="i1", title="Check login auth",
            instruction="POST /login with admin", reason="auth surface",
            skill="api-security", depends_on=[])
    _append(store, "hunt.intent_claimed", run_id="r1", intent_id="i1",
            title="Check login auth", attempt=1)
    _append(store, "hunt.tool_call", run_id="r1", tool="http_request",
            arguments={"method": "POST", "url": base + "/login?next=/",
                       "body": '{"user": "a"}'},
            role="worker", intent_id="i1")
    _append(store, "hunt.tool_result", run_id="r1", tool="http_request",
            result={"status": 200, "url": base + "/login?next=/",
                    "evidence_sha256": sha_a},
            role="worker", intent_id="i1")
    _append(store, "hunt.fact", run_id="r1", id="f1",
            text="login returns 200", source="target_response",
            confidence="observed", evidence_sha256=sha_a,
            intent_id="i1", role="worker")
    _append(store, "hunt.finding", run_id="r1", id="fd1",
            title="Auth bypass on login", severity="high",
            status="confirmed", evidence_sha256=sha_a,
            intent_id="i1", role="worker")
    _append(store, "hunt.intent_completed", run_id="r1", intent_id="i1",
            title="Check login auth", status="done", facts_written=2)
    _append(store, "hunt.intent_created", run_id="r1", role="planner",
            id="i2", title="Check IDOR on profile",
            instruction="GET /profile?id=2", reason="access control",
            skill="api-security", depends_on=[])
    _append(store, "hunt.intent_claimed", run_id="r1", intent_id="i2",
            title="Check IDOR on profile", attempt=1)
    _append(store, "hunt.tool_call", run_id="r1", tool="http_request",
            arguments={"method": "GET", "url": base + "/profile?id=2"},
            role="worker", intent_id="i2")
    _append(store, "hunt.tool_result", run_id="r1", tool="http_request",
            result={"status": 200, "url": base + "/profile?id=2",
                    "evidence_sha256": sha_b},
            role="worker", intent_id="i2")
    _append(store, "hunt.intent_blocked", run_id="r1", intent_id="i2",
            title="Check IDOR on profile",
            blocked_reason="paused: suspected honeypot")
    _append(store, "hunt.scope_denied", run_id="r1", host="evil.test",
            url="http://evil.test/x", error="out_of_scope", intent_id="i2")
    _append(store, "hunt.intent_rejected", run_id="r1", role="planner",
            title="No reason", instruction="x", reason="",
            reason_code="reason_required", message="reason is required")
    _append(store, "hunt.planner_concluded", run_id="r1", role="planner",
            summary="covered", reason="surface exhausted", goal_proven=False)

    analysis = analyze_hunt(store)
    assert analysis.run_id == "r1"
    asset = analysis.asset_graph
    exploration = analysis.exploration_graph
    assert "host:127.0.0.1:9" in asset.nodes
    assert "host:evil.test" in asset.nodes
    assert asset.nodes["host:evil.test"]["attributes"]["denied"] is True
    assert "endpoint:POST 127.0.0.1:9/login" in asset.nodes
    assert "endpoint:GET 127.0.0.1:9/profile" in asset.nodes
    assert "endpoint:GET 127.0.0.1:9/" in asset.nodes
    assert "parameter:POST 127.0.0.1:9/login:next" in asset.nodes
    assert "parameter:POST 127.0.0.1:9/login:user" in asset.nodes
    assert "parameter:GET 127.0.0.1:9/profile:id" in asset.nodes
    assert f"evidence:{sha_a}" in asset.nodes
    assert "finding:fd1" in asset.nodes
    assert asset.edges[("host:127.0.0.1:9",
                        "endpoint:POST 127.0.0.1:9/login",
                        "serves")]["relation"] == "serves"
    assert ("endpoint:POST 127.0.0.1:9/login", "finding:fd1",
            "has_finding") in asset.edges
    assert ("endpoint:POST 127.0.0.1:9/login", f"evidence:{sha_a}",
            "observed_as") in asset.edges
    assert ("finding:fd1", f"evidence:{sha_a}", "proven_by") in asset.edges

    assert "intent:i1" in exploration.nodes
    assert "intent:i2" in exploration.nodes
    assert "tool:http_request" in exploration.nodes
    assert "fact:f1" in exploration.nodes
    assert "finding:fd1" in exploration.nodes
    assert "denial:" in " ".join(exploration.nodes)
    assert "rejected:" in " ".join(exploration.nodes)
    assert "conclusion:" in " ".join(exploration.nodes)
    assert ("intent:i1", "fact:f1", "produced") in exploration.edges
    assert ("intent:i1", "finding:fd1", "produced") in exploration.edges
    assert ("intent:i1", "tool:http_request", "used") in exploration.edges
    assert exploration.nodes["intent:i1"]["attributes"]["status"] == "done"
    assert exploration.nodes["intent:i2"]["attributes"]["status"] == "blocked"

    link_keys = {(link["source"], link["target"], link["relation"])
                 for link in analysis.links}
    assert ("intent:i1", "endpoint:POST 127.0.0.1:9/login",
            "touched") in link_keys
    assert ("fact:f1", f"evidence:{sha_a}", "bound_to") in link_keys
    assert ("intent:i1", f"evidence:{sha_a}", "observed") in link_keys

    matrix = analysis.matrix
    assert matrix.columns == TEST_CLASSES
    assert matrix.rows == ["GET 127.0.0.1:9/",
                           "GET 127.0.0.1:9/profile",
                           "POST 127.0.0.1:9/login"]
    assert matrix.cells["POST 127.0.0.1:9/login"]["auth"]["status"] == "finding"
    assert matrix.cells["POST 127.0.0.1:9/login"]["recon"]["status"] == "tested"
    assert matrix.cells["GET 127.0.0.1:9/profile"]["access_control"]["status"] == "blocked"
    assert matrix.cells["GET 127.0.0.1:9/"]["auth"]["status"] == "untested"

    summary = analysis.summary
    assert summary["assets"] == {"hosts": 2, "endpoints": 3, "parameters": 3,
                                 "files": 0, "findings": 1, "evidence": 2}
    assert summary["exploration"]["intents"] == 2
    assert summary["exploration"]["tool_calls"] == 2
    assert summary["exploration"]["facts"] == 1
    assert summary["exploration"]["denied_requests"] == 1
    assert summary["exploration"]["rejected_intents"] == 1
    assert summary["matrix"]["rows"] == 3
    assert summary["matrix"]["cells"] == 30
    assert summary["matrix"]["finding"] == 1
    assert summary["matrix"]["blocked"] == 1
    assert summary["matrix"]["tested"] == 2
    assert summary["matrix"]["untested"] == 26
    assert summary["matrix"]["covered"] == 3
    assert summary["matrix"]["coverage_ratio"] == 0.1
    assert summary["matrix"]["uncovered"][0]["asset"] == "GET 127.0.0.1:9/"
    text = format_matrix(analysis)
    assert "legend:" in text and "POST 127.0.0.1:9/login" in text

    # Re-analysis is deterministic and read-only.
    again = analyze_hunt(store, run_id="r1")
    assert again.to_dict() == analysis.to_dict()
    store.close()


def test_denied_only_endpoint_excluded_from_matrix(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    _append(store, "hunt.started", run_id="r2", goal="recon",
            target="http://127.0.0.1:9/", scope=["127.0.0.1:9"])
    _append(store, "hunt.tool_call", run_id="r2", tool="http_request",
            arguments={"method": "GET", "url": "http://127.0.0.1:9/out"},
            role="single", intent_id=None)
    _append(store, "hunt.tool_result", run_id="r2", tool="http_request",
            result={"error": "out_of_scope", "url": "http://127.0.0.1:9/out"},
            role="single", intent_id=None)
    _append(store, "hunt.scope_denied", run_id="r2", host="127.0.0.1:9",
            url="http://127.0.0.1:9/out", error="out_of_scope")
    analysis = analyze_hunt(store, run_id="r2")
    assert analysis.matrix.rows == ["GET 127.0.0.1:9/"]
    assert analysis.summary["exploration"]["denied_requests"] == 1
    assert analysis.summary["assets"]["endpoints"] == 2
    assert analysis.asset_graph.nodes["endpoint:GET 127.0.0.1:9/out"][
        "attributes"]["denied"] is True
    store.close()


@pytest.fixture()
def target_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append({"path": self.path, "headers": dict(self.headers)})
            payload = json.dumps({"ok": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def test_team_run_records_coverage_and_codemode_inner_calls(tmp_path, target_server):
    base, seen = target_server
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Recon root and API", "instruction": "GET / and /api",
            "reason": "map the surface before deeper tests",
            "skill": "api-recon"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    code = f"""
r = http_request('GET', '{base}/api')
print(r['status'])
"""
    worker = ScriptedProvider(responses=[
        tool_call_response("execute_code", {"code": code}, call_id="w1"),
        tool_call_response("add_note", {"text": "api answers 200",
                                        "kind": "fact",
                                        "source": "target_response"},
                           call_id="w2"),
        text_response("recon done"),
    ], model="worker-model")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="map the surface", target=base + "/",
                        workspace=tmp_path / "ws", mode="team", workers=1,
                        ttda_enabled=False)
    summary = TeamEngine(planner, worker, store, config).run()

    assert summary.status == "finished"
    assert summary.coverage["matrix"]["rows"] >= 2
    assert summary.coverage["exploration"]["tool_calls"] >= 2
    assert summary.coverage["assets"]["evidence"] >= 1
    coverage_events = [e for e in store.list_events(limit=500)
                       if e.event_type == "hunt.coverage"]
    assert len(coverage_events) == 1
    assert coverage_events[0].payload["summary"]["matrix"]["rows"] >= 2
    assert store.verify_chain() == (True, None)

    db = tmp_path / "lasr.db"
    env = {**os.environ}
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "coverage", "--db", str(db),
         "--json"], capture_output=True, text=True, env=env)
    assert listed.returncode == 0, listed.stderr
    payload = json.loads(listed.stdout)
    assert payload["run_id"] == summary.run_id
    assert payload["summary"]["matrix"]["rows"] >= 2
    rows = payload["matrix"]["rows"]
    assert f"GET {base.removeprefix('http://')}/" in rows
    assert f"GET {base.removeprefix('http://')}/api" in rows
    assert payload["asset_graph"]["kind"] == "asset"
    assert payload["exploration_graph"]["kind"] == "exploration"
    assert payload["links"]
    human = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "coverage", "--db", str(db)],
        capture_output=True, text=True, env=env)
    assert human.returncode == 0, human.stderr
    assert "Coverage:" in human.stdout and "legend:" in human.stdout
    assert "/api" in human.stdout
    store.close()


def test_coverage_tracks_agent_reported_vs_machine_observed_provenance(tmp_path):
    store = EventStore(tmp_path / "prov.db")
    try:
        _append(store, "hunt.started", run_id="r1", goal="g",
                target="http://127.0.0.1:9/", scope=["127.0.0.1:9"])
        _append(store, "harness.run_created", run_id="r1",
                target="127.0.0.1:9", scope=["127.0.0.1:9"])
        _append(store, "harness.intent_created", run_id="r1",
                intent_id="h1", packet={"objective": "check auth"})
        _append(store, "harness.intent_claimed", run_id="r1",
                intent_id="h1", attempt=1)
        _append(store, "harness.intent_heartbeat", run_id="r1",
                intent_id="h1", attempt=1, coverage_delta=[{
                    "host": "127.0.0.1:9", "method": "GET",
                    "path": "/self-reported", "test_class": "auth",
                    "status": "tested"}])
        _append(store, "hunt.tool_call", run_id="r1", tool="http_request",
                arguments={"method": "GET",
                           "url": "http://127.0.0.1:9/observed"},
                role="worker", intent_id="")
        _append(store, "hunt.tool_result", run_id="r1", tool="http_request",
                result={"status": 200,
                        "url": "http://127.0.0.1:9/observed"},
                role="worker", intent_id="")
        analysis = analyze_hunt(store, run_id="r1")
        self_reported = analysis.matrix.cells[
            "GET 127.0.0.1:9/self-reported"]["auth"]
        assert self_reported["provenance"] == ["agent_reported"]
        observed = analysis.matrix.cells["GET 127.0.0.1:9/observed"]
        assert any("machine_observed" in cell["provenance"]
                   for cell in observed.values())
        payload = analysis.matrix.to_dict()
        assert payload["provenance_counts"]["agent_reported"] >= 1
        assert payload["provenance_counts"]["machine_observed"] >= 1
    finally:
        store.close()
