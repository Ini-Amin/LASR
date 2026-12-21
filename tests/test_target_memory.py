"""Hermetic tests for cross-run target memory loaded from prior events."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import ScriptedProvider, text_response
from lasr.store import EventStore
from lasr.target_memory import (load_target_memory, normalize_target,
                                render_target_memory)
from lasr.team import TeamEngine


class _Lab:
    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                payload = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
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


def _seed_prior_run(store, target: str, *, run_id: str = "prior-1") -> None:
    store.append("hunt.started", {
        "run_id": run_id, "goal": "prior hunt", "target": target,
        "scope": [normalize_target(target)]})
    store.append("hunt.finding", {
        "run_id": run_id, "id": "f-prior", "title": "BOLA on profile",
        "severity": "high", "status": "confirmed",
        "verification_method": "two-identity replay",
        "evidence_sha256": "a" * 64,
        "replay_request": {"method": "GET", "url": target + "/api/profile?id=2"},
        "caller_privilege": "user"})
    store.append("hunt.fact", {
        "run_id": run_id, "text": "/api/profile?id=2 returns another user's row",
        "endpoint": target + "/api/profile?id=2", "identity": "bob",
        "method": "GET", "status": 200, "verdict": "vulnerable",
        "evidence_sha256": "a" * 64})
    store.append("hunt.hypothesis_created", {
        "run_id": run_id, "id": "h-1",
        "statement": "Profile endpoint trusts user-supplied id",
        "disprove_if": "id=2 returns the caller's own row",
        "status": "supported", "confidence": 0.9})
    store.append("identity.diff", {
        "run_id": run_id, "url": target + "/admin", "identities": ["alice", "bob"]})


def test_target_memory_isolates_targets_and_excludes_current_run(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    _seed_prior_run(store, "http://127.0.0.1:9001")
    _seed_prior_run(store, "http://example.test", run_id="other-run")
    memory = load_target_memory(store, ["http://127.0.0.1:9001"],
                                exclude_run_id="current")
    assert memory["runs"] == 1
    assert memory["run_ids"] == ["prior-1"]
    assert [item["title"] for item in memory["findings"]] == ["BOLA on profile"]
    assert memory["facts"][0]["identity"] == "bob"
    assert memory["hypotheses"][0]["status"] == "supported"
    assert "http://127.0.0.1:9001/api/profile?id=2" in memory["tested_endpoints"]
    # Current run events are excluded.
    store.append("hunt.started", {
        "run_id": "current", "target": "http://127.0.0.1:9001",
        "scope": ["127.0.0.1:9001"]})
    store.append("hunt.finding", {
        "run_id": "current", "title": "Current only", "status": "confirmed",
        "severity": "low", "evidence_sha256": "b" * 64})
    current = load_target_memory(store, ["http://127.0.0.1:9001"],
                                 exclude_run_id="current")
    assert current["run_ids"] == ["prior-1"]
    assert [item["title"] for item in current["findings"]] == ["BOLA on profile"]
    rendered = render_target_memory(current)
    assert "BOLA on profile" in rendered
    assert "bob" in rendered
    assert "prior observations" in rendered
    assert normalize_target("https://Example.test/x") == "example.test"
    store.close()


def test_engine_injects_cross_run_memory_into_system_prompt(tmp_path):
    lab = _Lab()
    try:
        store = EventStore(tmp_path / "lasr.db")
        _seed_prior_run(store, lab.base)
        provider = ScriptedProvider(responses=[text_response("done")])
        config = HuntConfig(goal="continue hunt", target=lab.base,
                            workspace=tmp_path / "ws", max_steps=2)
        engine = HuntEngine(provider, store, config)
        engine.run()
        system = provider.calls[0]["messages"][0]["content"]
        assert "Cross-run target memory" in system
        assert "BOLA on profile" in system
        loaded = store.events_by_type("hunt.memory_loaded")
        assert loaded and loaded[-1].payload["runs"] == 1
        store.close()
    finally:
        lab.close()


def test_team_injects_cross_run_memory_into_planner_prompt(tmp_path):
    lab = _Lab()
    try:
        store = EventStore(tmp_path / "lasr.db")
        _seed_prior_run(store, lab.base)
        planner = ScriptedProvider(responses=[text_response("Nothing new.")],
                                   model="planner-model")
        worker = ScriptedProvider(responses=[], model="worker-model")
        config = HuntConfig(goal="continue hunt", target=lab.base,
                            workspace=tmp_path / "ws", mode="team",
                            max_rounds=1, max_steps=2)
        team = TeamEngine(planner, worker, store, config)
        team.run()
        system = planner.calls[0]["messages"][0]["content"]
        assert "Cross-run target memory" in system
        assert "BOLA on profile" in system
        store.close()
    finally:
        lab.close()


def test_cli_memory_show(tmp_path):
    import subprocess
    import sys
    store = EventStore(tmp_path / "lasr.db")
    _seed_prior_run(store, "http://127.0.0.1:9001")
    store.close()
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "memory", "show",
         "http://127.0.0.1:9001", "--db", str(tmp_path / "lasr.db")],
        check=True, capture_output=True, text=True)
    assert "BOLA on profile" in proc.stdout
    proc_json = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "memory", "show",
         "http://127.0.0.1:9001", "--db", str(tmp_path / "lasr.db"),
         "--json"], check=True, capture_output=True, text=True)
    data = json.loads(proc_json.stdout)
    assert data["runs"] == 1
    assert data["findings"][0]["title"] == "BOLA on profile"

