"""Hermetic tests for attack-chain exposure in planner snapshots and CLI."""
from __future__ import annotations

import json
import subprocess
import sys

from lasr.engine import HuntConfig
from lasr.llm import (ScriptedProvider, text_response, tool_call_response)
from lasr.store import EventStore
from lasr.team import TeamEngine


def _seed_chain_events(store: EventStore, run_id: str, host: str = "example.test") -> None:
    store.append("surface.inventory", {
        "run_id": run_id, "url": f"http://{host}/api/items",
        "status": 200, "document": "openapi", "source": "openapi",
        "evidence_sha256": "ev-surface", "hosts": [host],
        "endpoints": [{
            "method": "GET", "host": host, "path": "/api/items",
            "params": [{"name": "id", "location": "query"}],
            "source": "openapi"}],
        "counts": {"hosts": 1, "endpoints": 1, "params": 1}})
    store.append("hunt.finding", {
        "run_id": run_id, "id": "find-1", "title": "Verbose error leak",
        "description": f"stack trace disclosure at http://{host}/api/items",
        "verification_method": "response comparison", "severity": "low",
        "status": "confirmed", "evidence_sha256": "ev-f1"})
    store.append("hunt.finding", {
        "run_id": run_id, "id": "find-2", "title": "SQL injection",
        "description": f"injection in id parameter at http://{host}/api/items",
        "verification_method": "time differential", "severity": "high",
        "status": "confirmed", "evidence_sha256": "ev-f2"})


def test_team_snapshot_and_planner_tool_expose_attack_chains(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(
        goal="extend the escalation chain", target="http://127.0.0.1:9",
        workspace=tmp_path / "ws", mode="team", workers=1,
        max_rounds=1, max_steps=2, max_tool_calls=10)
    planner = ScriptedProvider(responses=[
        tool_call_response("attack_chain", {"limit": 3}, call_id="p1"),
        tool_call_response("add_intent", {
            "title": "Confirm SQLi", "instruction": "test id parameter",
            "reason": "chain shows info disclosure escalates to injection"},
            call_id="p2"),
        text_response("queued"),
    ], model="planner-model")
    worker = ScriptedProvider(
        responses=[text_response("nothing new")], model="worker-model")
    team = TeamEngine(planner, worker, store, config)
    _seed_chain_events(store, team.run_id)
    team.run()
    messages = planner.calls[0]["messages"]
    snapshot_text = "\n".join(str(m.get("content") or "") for m in messages)
    assert "attack_chains" in snapshot_text
    assert "/api/items" in snapshot_text
    assert '"count": 1' in snapshot_text or '"count":' in snapshot_text
    tool_messages = []
    for call in planner.calls:
        for message in call["messages"]:
            if message.get("role") == "tool":
                tool_messages.append(str(message.get("content") or ""))
    combined = "\n".join(tool_messages)
    assert "SQL injection" in combined
    assert "escalates_to" not in combined  # bounded chain view, not full graph
    assert "classes" in combined
    store.close()


def test_cli_chains_text_and_json(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    _seed_chain_events(store, "chain-cli")
    store.close()
    proc_json = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "chains", "--db", str(db),
         "--run-id", "chain-cli", "--json"],
        check=True, capture_output=True, text=True)
    data = json.loads(proc_json.stdout)
    assert data["count"] >= 1
    assert data["summary"]["nodes"] >= 3
    assert any("SQL injection" in str(node.get("label"))
               for node in data["nodes"])
    proc_text = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "chains", "--db", str(db),
         "--run-id", "chain-cli"],
        check=True, capture_output=True, text=True)
    assert "Chains:" in proc_text.stdout
    assert "SQL injection" in proc_text.stdout
