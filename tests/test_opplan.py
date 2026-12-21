"""OPPLAN DAG validation and dependency-aware execution."""
from __future__ import annotations

import json
import sys

import pytest

from lasr import cli
from lasr.opplan import OPPlan, PlanError


def _plan_data(**overrides):
    data = {
        "schema_version": 1,
        "title": "lab plan",
        "nodes": [
            {"id": "recon", "title": "Recon", "tool": "http_request",
             "args": {"method": "GET", "url": "http://127.0.0.1:8080/api/"}},
            {"id": "verify", "title": "Verify", "depends_on": ["recon"],
             "tool": "add_note", "args": {"text": "verified"}},
            {"id": "report", "title": "Report", "depends_on": ["verify"]},
        ],
    }
    data.update(overrides)
    return data


def test_opplan_rejects_cycles_unknown_dependencies_and_duplicates():
    with pytest.raises(PlanError, match="duplicate"):
        OPPlan.from_dict({"schema_version": 1, "nodes": [
            {"id": "a", "title": "A"}, {"id": "a", "title": "B"}]})
    with pytest.raises(PlanError, match="unknown dependency"):
        OPPlan.from_dict({"schema_version": 1, "nodes": [
            {"id": "a", "title": "A", "depends_on": ["missing"]}]})
    with pytest.raises(PlanError, match="cycle"):
        OPPlan.from_dict({"schema_version": 1, "nodes": [
            {"id": "a", "title": "A", "depends_on": ["b"]},
            {"id": "b", "title": "B", "depends_on": ["a"]}]})
    with pytest.raises(PlanError, match="schema"):
        OPPlan.from_dict({"schema_version": 2, "nodes": [
            {"id": "a", "title": "A"}]})


def test_opplan_transitions_retry_and_blocks_dependents():
    plan = OPPlan.from_dict({"schema_version": 1, "nodes": [
        {"id": "a", "title": "A"},
        {"id": "b", "title": "B", "depends_on": ["a"], "max_attempts": 2},
        {"id": "c", "title": "C", "depends_on": ["b"]},
    ]})
    assert plan.ready() == ["a"]
    assert plan.status("a") == "pending"
    with pytest.raises(PlanError, match="not ready"):
        plan.start("b")
    plan.start("a")
    assert plan.status("a") == "running"
    plan.complete("a", {"ok": True})
    assert plan.status("a") == "done"
    assert plan.ready() == ["b"]
    plan.start("b")
    plan.fail("b", "transient")
    assert plan.status("b") == "pending"
    assert plan.ready() == ["b"]
    plan.start("b")
    plan.fail("b", "final")
    assert plan.status("b") == "failed"
    assert plan.status("c") == "blocked"
    assert plan.ready() == []
    summary = plan.summary()
    assert summary["counts"] == {
        "pending": 0, "running": 0, "done": 1, "failed": 1, "blocked": 1}
    assert summary["failed"] == ["b"]
    assert summary["blocked"] == ["c"]


def test_opplan_run_all_executes_ready_nodes_and_records_results():
    plan = OPPlan.from_dict(_plan_data())
    calls: list[str] = []

    def executor(node):
        calls.append(node.id)
        if node.id == "verify":
            raise RuntimeError("verification failed")
        return {"id": node.id}

    summary = plan.run_all(executor)
    assert calls == ["recon", "verify"]
    assert summary["counts"]["done"] == 1
    assert summary["counts"]["failed"] == 1
    assert summary["counts"]["blocked"] == 1


def test_cli_opplan_validates_and_prints_json(tmp_path, monkeypatch, capsys):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(_plan_data()), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "lasr", "opplan", "--file", str(path), "--json"])
    cli.main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["title"] == "lab plan"
    assert payload["ready"] == ["recon"]
    assert payload["counts"]["pending"] == 3


def _local_target():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(self.path)
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", seen


def _opplan_events(store, event_type):
    return [json.loads(row[0]) for row in store._db.execute(
        "SELECT payload_json FROM events WHERE event_type = ? ORDER BY seq",
        (event_type,)).fetchall()]


def test_team_engine_executes_opplan_nodes_in_dependency_order(tmp_path):
    from lasr.engine import HuntConfig
    from lasr.llm import ScriptedProvider, text_response
    from lasr.store import EventStore
    from lasr.team import TeamEngine

    server, base, seen = _local_target()
    try:
        plan_path = tmp_path / "plan.json"
        plan_path.write_text(json.dumps({
            "schema_version": 1,
            "title": "wired plan",
            "nodes": [
                {"id": "recon", "title": "Recon", "tool": "http_request",
                 "args": {"method": "GET", "url": base + "/api/one"}},
                {"id": "verify", "title": "Verify", "depends_on": ["recon"],
                 "tool": "http_request",
                 "args": {"method": "GET", "url": base + "/api/two"}},
            ],
        }), encoding="utf-8")
        store = EventStore(tmp_path / "lasr.db")
        planner = ScriptedProvider(responses=[text_response("plan complete")],
                                   model="planner-model")
        worker = ScriptedProvider(responses=[], model="worker-model")
        config = HuntConfig(
            goal="execute the operator plan", target=base,
            workspace=tmp_path / "ws", mode="team", opplan_path=plan_path,
            max_rounds=1, workers=1, reviewer_enabled=False,
            settlement_enabled=False, ttda_enabled=False)
        summary = TeamEngine(planner, worker, store, config).run()
        assert seen == ["/api/one", "/api/two"]
        assert summary.runtime["opplan"]["counts"]["done"] == 2
        nodes = _opplan_events(store, "hunt.opplan_node")
        assert [item["id"] for item in nodes] == ["recon", "verify"]
        assert all(item["status"] == "done" for item in nodes)
        assert _opplan_events(store, "hunt.opplan_loaded")
        assert _opplan_events(store, "hunt.opplan_completed")
        store.close()
    finally:
        server.shutdown()
        server.server_close()


def test_team_engine_opplan_failure_blocks_dependents(tmp_path):
    from lasr.engine import HuntConfig
    from lasr.llm import ScriptedProvider, text_response
    from lasr.store import EventStore
    from lasr.team import TeamEngine

    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps({
        "schema_version": 1,
        "nodes": [
            {"id": "probe", "tool": "shell",
             "args": {"command": "python3 -c \"import sys; sys.exit(3)\""}},
            {"id": "follow", "depends_on": ["probe"], "tool": "add_note",
             "args": {"text": "should not run"}},
        ],
    }), encoding="utf-8")
    store = EventStore(tmp_path / "lasr.db")
    planner = ScriptedProvider(responses=[text_response("done")],
                               model="planner-model")
    worker = ScriptedProvider(responses=[], model="worker-model")
    config = HuntConfig(
        goal="plan failure propagation", target="http://127.0.0.1:9",
        workspace=tmp_path / "ws", mode="team", opplan_path=plan_path,
        max_rounds=1, workers=1, reviewer_enabled=False,
        settlement_enabled=False, ttda_enabled=False)
    summary = TeamEngine(planner, worker, store, config).run()
    assert summary.runtime["opplan"]["counts"]["failed"] == 1
    assert summary.runtime["opplan"]["counts"]["blocked"] == 1
    nodes = {item["id"]: item for item in _opplan_events(store, "hunt.opplan_node")}
    assert nodes["probe"]["status"] == "failed"
    assert nodes["follow"]["status"] == "blocked"
    assert nodes["follow"]["attempt"] == 0
    store.close()


def test_hunt_cli_accepts_opplan_flag(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace
    import lasr.cli as cli

    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(_plan_data()), encoding="utf-8")
    captured = {}

    def spec(model):
        return SimpleNamespace(model=model, base_url="http://127.0.0.1:9/v1",
                               api_key="", reasoning_effort="")

    monkeypatch.setattr(cli, "resolve_hunt_providers",
                        lambda args: (spec("p"), spec("w")))
    monkeypatch.setattr(cli, "resolve_reviewer_provider",
                        lambda args, worker_spec: spec("r"))
    monkeypatch.setattr(cli, "resolve_fallback_provider", lambda args: None)
    monkeypatch.setattr(cli, "_provider_from_spec",
                        lambda resolved, timeout: SimpleNamespace(resolved=resolved))

    class FakeSummary:
        status = "finished"
        warnings = []

        def to_dict(self):
            return {"status": "finished"}

    class FakeTeamEngine:
        def __init__(self, planner, worker, store, config, **kwargs):
            captured["config"] = config

        def run(self):
            return FakeSummary()

    monkeypatch.setattr(cli, "TeamEngine", FakeTeamEngine)
    monkeypatch.setattr(sys, "argv", [
        "lasr", "hunt", "--db", str(tmp_path / "h.db"),
        "--workspace", str(tmp_path / "ws"), "--target", "http://127.0.0.1:9",
        "--goal", "plan wiring", "--opplan", str(plan_path),
        "--no-reviewer"])
    cli.main()
    out = capsys.readouterr().out
    assert json.loads(out)["status"] == "finished"
    assert captured["config"].opplan_path == str(plan_path)
