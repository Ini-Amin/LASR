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
