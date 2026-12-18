"""Hermetic tests for resumable sessions reconstructed from the event store."""
from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.sessions import list_runs, load_run_state
from lasr.store import EventStore
from lasr.team import TeamEngine


@pytest.fixture()
def target_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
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


def test_single_mode_resume_restores_messages_and_counters(tmp_path, target_server):
    base, seen = target_server
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    first_provider = ScriptedProvider(responses=[
        tool_call_response("http_request", {"method": "GET", "url": base + "/first"},
                           call_id="c1"),
    ], model="single-model")
    config = HuntConfig(goal="resume single", target=base, workspace=tmp_path / "ws",
                        mode="single", max_steps=1, max_llm_calls=1,
                        max_tool_calls=5, reviewer_enabled=False,
                        settlement_enabled=False)
    first = HuntEngine(first_provider, store, config).run()
    assert first.status == "budget_steps"
    assert first.steps == 1 and first.tool_calls == 1
    run_id = first.run_id
    state = load_run_state(store, run_id)
    assert state["mode"] == "single"
    assert state["status"] == "budget_steps"
    assert state["counters"]["steps"] == 1
    assert len(state["messages"]) >= 4
    assert list_runs(store)[0]["run_id"] == run_id
    store.close()

    reopened = EventStore(db)
    second_provider = ScriptedProvider(responses=[
        text_response("resumed and finished"),
    ], model="single-model")
    resume_config = HuntConfig(goal="resume single", target=base,
                               workspace=tmp_path / "ws", mode="single",
                               max_steps=3, max_llm_calls=3, max_tool_calls=5,
                               reviewer_enabled=False, settlement_enabled=False,
                               resume_run_id=run_id)
    second = HuntEngine(second_provider, reopened, resume_config).run()
    assert second.status == "finished"
    assert second.run_id == run_id
    assert second.resumed_from == run_id
    assert second.steps == 2 and second.llm_calls == 2
    assert second.tool_calls == 1
    assert second.final_message == "resumed and finished"
    restored_messages = second_provider.calls[0]["messages"]
    assert any(message.get("role") == "tool" and "/first" in str(message.get("content"))
               for message in restored_messages)
    assert seen == ["/first"]
    events = [e.event_type for e in reopened.list_events(limit=500)]
    assert "hunt.resumed" in events
    assert events.count("hunt.message") >= 4
    assert reopened.verify_chain() == (True, None)
    reopened.close()


def test_team_mode_resume_restores_intents_and_blackboard(tmp_path, target_server):
    base, seen = target_server
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Recon root", "instruction": "GET / and note what answers",
            "reason": "map the root surface first", "skill": "api-recon"},
            call_id="p1"),
        text_response("queued recon"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                           call_id="w1"),
        tool_call_response("add_note", {"text": "root answered 200 json",
                                        "category": "fact"}, call_id="w2"),
        text_response("recon done, fact recorded"),
    ], model="worker-model")
    config = HuntConfig(goal="resume team", target=base, workspace=tmp_path / "ws",
                        mode="team", workers=1, max_rounds=1, max_llm_calls=10,
                        max_tool_calls=10, reviewer_enabled=False,
                        settlement_enabled=False)
    first = TeamEngine(planner, worker, store, config).run()
    assert first.status == "budget_rounds"
    assert first.rounds == 1
    assert first.intents_by_state == {"done": 1}
    assert first.facts == 1
    run_id = first.run_id
    state = load_run_state(store, run_id)
    assert state["mode"] == "team"
    assert [intent["status"] for intent in state["intents"]] == ["done"]
    assert {entry["kind"] for entry in state["notes"]} == {"reason", "fact"}
    assert state["counters"]["rounds"] == 1
    store.close()

    reopened = EventStore(db)
    planner2 = ScriptedProvider(responses=[
        tool_call_response("conclude", {"summary": "all done", "goal_proven": True},
                           call_id="p2"),
    ], model="planner-model")
    worker2 = ScriptedProvider(responses=[], model="worker-model")
    resume_config = HuntConfig(goal="resume team", target=base,
                               workspace=tmp_path / "ws", mode="team", workers=1,
                               max_rounds=2, max_llm_calls=10, max_tool_calls=10,
                               reviewer_enabled=False, settlement_enabled=False,
                               resume_run_id=run_id)
    second = TeamEngine(planner2, worker2, reopened, resume_config).run()
    assert second.status == "finished"
    assert second.run_id == run_id
    assert second.resumed_from == run_id
    assert second.rounds == 2
    assert second.intents_by_state == {"done": 1}
    assert second.facts == 1
    assert second.final_message == "all done"
    assert second.llm_calls == 6
    assert second.per_role["planner"]["llm_calls"] == 3
    assert second.per_role["worker"]["llm_calls"] == 3
    planner_messages = planner2.calls[0]["messages"]
    snapshot = planner_messages[1]["content"]
    assert "Recon root" in snapshot and "root answered 200 json" in snapshot
    assert seen == ["/"]
    events = [e.event_type for e in reopened.list_events(limit=500)]
    assert "hunt.resumed" in events
    assert reopened.verify_chain() == (True, None)
    reopened.close()


def test_resume_synthesizes_interrupted_unknown_outcome_for_dangling_tool_call(tmp_path):
    store = EventStore(tmp_path / "dangling.db")
    store.append("hunt.started", {
        "run_id": "run-dangling", "mode": "single", "goal": "resume dangling",
        "target": "http://127.0.0.1:9", "scope": ["127.0.0.1"],
        "workspace": str(tmp_path / "ws")})
    store.append("hunt.message", {"run_id": "run-dangling", "message": {
        "role": "assistant", "content": "",
        "tool_calls": [{"id": "c1", "type": "function", "function": {
            "name": "http_request",
            "arguments": json.dumps({"method": "GET",
                                     "url": "http://127.0.0.1:9/maybe-ran"})}}]}})
    store.append("hunt.summary", {
        "run_id": "run-dangling", "status": "interrupted",
        "goal": "resume dangling", "target": "http://127.0.0.1:9",
        "scope": ["127.0.0.1"], "workspace": str(tmp_path / "ws")})
    state = load_run_state(store, "run-dangling")
    assert state["dangling_tool_calls"] == ["c1"]
    tool_messages = [m for m in state["messages"] if m.get("role") == "tool"]
    assert len(tool_messages) == 1
    assert tool_messages[0]["tool_call_id"] == "c1"
    payload = json.loads(tool_messages[0]["content"])
    assert payload["error"] == "interrupted_unknown_outcome"
    assert payload["status"] == "unknown"
    assert "do not assume it did not run" in payload["message"]
    store.close()


def test_sessions_cli_list_and_show(tmp_path, target_server):
    base, _ = target_server
    db = tmp_path / "cli.db"
    store = EventStore(db)
    provider = ScriptedProvider(responses=[text_response("done")],
                                model="single-model")
    config = HuntConfig(goal="cli session", target=base, workspace=tmp_path / "ws",
                        mode="single", max_steps=2, max_llm_calls=2,
                        reviewer_enabled=False, settlement_enabled=False)
    summary = HuntEngine(provider, store, config).run()
    store.close()
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "sessions", "list", "--db", str(db)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    runs = json.loads(listed.stdout)
    assert runs[0]["run_id"] == summary.run_id
    shown = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "sessions", "show", summary.run_id,
         "--db", str(db)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    state = json.loads(shown.stdout)
    assert state["run_id"] == summary.run_id
    assert state["goal"] == "cli session"
    assert state["status"] == "finished"


def test_single_hunt_writes_verified_run_manifest(tmp_path):
    from lasr.observability import RunManifest
    store = EventStore(tmp_path / "manifest.db")
    provider = ScriptedProvider(responses=[text_response("done")],
                                model="single-model")
    config = HuntConfig(goal="manifest single", target="http://127.0.0.1:9",
                        scope=["127.0.0.1"], workspace=tmp_path / "ws",
                        mode="single", max_steps=1, max_llm_calls=1,
                        max_tool_calls=1, reviewer_enabled=False,
                        settlement_enabled=False)
    summary = HuntEngine(provider, store, config).run()
    manifest_path = tmp_path / "ws" / "run-manifest.json"
    assert manifest_path.exists()
    assert (manifest_path.stat().st_mode & 0o777) == 0o600
    assert RunManifest.verify(manifest_path)
    record = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert record["run_id"] == summary.run_id
    assert record["safe_config"]["mode"] == "single"
    assert record["safe_config"]["target"] == "http://127.0.0.1:9"
    assert record["safe_config"]["scope"] == ["127.0.0.1"]
    assert summary.manifest["verified"] is True
    assert summary.manifest["warnings"] == []
    assert summary.warnings == []
    assert "api_key" not in json.dumps(record["safe_config"])
    state = load_run_state(store, summary.run_id)
    assert state["manifest"]["verified"] is True
    assert state["manifest_warnings"] == []
    manifest_events = [e.payload for e in store.list_events(limit=500)
                       if e.event_type == "hunt.manifest"]
    assert len(manifest_events) == 1
    assert manifest_events[0]["manifest_sha256"] == record["manifest_sha256"]
    assert store.verify_chain() == (True, None)
    store.close()


def test_resume_warns_on_manifest_target_scope_and_config_mismatch(
        tmp_path, target_server):
    base, seen = target_server
    db = tmp_path / "resume-manifest.db"
    store = EventStore(db)
    first_provider = ScriptedProvider(responses=[
        tool_call_response("http_request", {"method": "GET", "url": base + "/first"},
                           call_id="c1"),
    ], model="single-model")
    config = HuntConfig(goal="resume manifest", target=base,
                        scope=["127.0.0.1"], workspace=tmp_path / "ws",
                        mode="single", max_steps=1, max_llm_calls=1,
                        max_tool_calls=5, reviewer_enabled=False,
                        settlement_enabled=False)
    first = HuntEngine(first_provider, store, config).run()
    run_id = first.run_id
    store.close()

    reopened = EventStore(db)
    second_provider = ScriptedProvider(responses=[
        text_response("resumed and finished")], model="single-model")
    resume_config = HuntConfig(goal="resume manifest", target=base + "/changed",
                               scope=["127.0.0.1", "localhost"],
                               workspace=tmp_path / "ws", mode="single",
                               max_steps=3, max_llm_calls=3, max_tool_calls=5,
                               reviewer_enabled=False, settlement_enabled=False,
                               resume_run_id=run_id)
    second = HuntEngine(second_provider, reopened, resume_config).run()
    assert second.status == "finished"
    assert set(second.manifest["warnings"]) >= {
        "manifest_target_mismatch", "manifest_scope_mismatch",
        "manifest_config_sha256_mismatch"}
    assert second.warnings
    resumed_events = [e.payload for e in reopened.list_events(limit=500)
                      if e.event_type == "hunt.manifest"]
    assert resumed_events[-1]["warnings"] == second.manifest["warnings"]
    state = load_run_state(reopened, run_id)
    assert state["manifest_warnings"] == second.manifest["warnings"]
    reopened.close()


def test_team_hunt_writes_manifest_and_warns_on_resume_config_mismatch(tmp_path):
    from lasr.observability import RunManifest
    db = tmp_path / "team-manifest.db"
    store = EventStore(db)
    planner = ScriptedProvider(responses=[
        tool_call_response("conclude", {"summary": "done", "goal_proven": True},
                           call_id="p1"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[], model="worker-model")
    config = HuntConfig(goal="team manifest", target="http://127.0.0.1:9",
                        scope=["127.0.0.1"], workspace=tmp_path / "ws",
                        mode="team", workers=1, max_rounds=1, max_llm_calls=4,
                        max_tool_calls=4, reviewer_enabled=False,
                        settlement_enabled=False)
    first = TeamEngine(planner, worker, store, config).run()
    assert first.status == "finished"
    manifest_path = tmp_path / "ws" / "run-manifest.json"
    assert manifest_path.exists()
    assert RunManifest.verify(manifest_path)
    assert first.manifest["verified"] is True
    assert first.manifest["warnings"] == []
    run_id = first.run_id
    store.close()

    reopened = EventStore(db)
    planner2 = ScriptedProvider(responses=[
        tool_call_response("conclude", {"summary": "done again",
                                        "goal_proven": True}, call_id="p2"),
    ], model="planner-model")
    worker2 = ScriptedProvider(responses=[], model="worker-model")
    resume_config = HuntConfig(goal="team manifest", target="http://127.0.0.1:9",
                               scope=["127.0.0.1"], workspace=tmp_path / "ws",
                               mode="team", workers=1, max_rounds=2,
                               max_llm_calls=8, max_tool_calls=4,
                               reviewer_enabled=False, settlement_enabled=False,
                               resume_run_id=run_id)
    second = TeamEngine(planner2, worker2, reopened, resume_config).run()
    assert second.status == "finished"
    assert "manifest_config_sha256_mismatch" in second.manifest["warnings"]
    assert "manifest_target_mismatch" not in second.manifest["warnings"]
    assert "manifest_scope_mismatch" not in second.manifest["warnings"]
    assert second.warnings
    reopened.close()
