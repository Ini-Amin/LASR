"""Step-back and reconsideration heuristics."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.blackboard import StepBackAdvisor
from lasr.engine import HuntConfig
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine


class _Lab:
    def __init__(self):
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.hits.append(self.path)
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # noqa: ANN002
                pass

        self.hits: list[str] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()


def _team(tmp_path, planner, worker, target, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues", target=target,
                        workspace=tmp_path / "ws", mode="team", **overrides)
    return TeamEngine(planner, worker, store, config), store


def _events(store: EventStore, event_type: str) -> list[dict]:
    rows = store._db.execute(  # noqa: SLF001 - test inspection
        "SELECT payload_json FROM events WHERE event_type = ? ORDER BY seq",
        (event_type,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def test_step_back_advisor_thresholds_window_and_cap():
    advisor = StepBackAdvisor(max_prompts=2, thresholds={
        "loop_guard": 1, "tool_error": 2, "no_progress": 2})
    assert advisor.observe("tool_error", scope="intent-a",
                           detail="http_request:out_of_scope",
                           window="s1") is None
    decision = advisor.observe("tool_error", scope="intent-a",
                               detail="http_request:out_of_scope",
                               window="s1")
    assert decision is not None
    assert decision.reason == "repeated_errors"
    assert "change approach" in decision.message.lower()
    assert decision.prompts_emitted == 1
    # Same signal/window is recorded once only.
    assert advisor.observe("tool_error", scope="intent-a",
                           detail="http_request:out_of_scope",
                           window="s1") is None
    assert advisor.observe("tool_error", scope="intent-a",
                           detail="http_request:out_of_scope",
                           window="s1") is None

    loop = advisor.observe("loop_guard", scope="intent-a",
                           detail="shell repeated", window="s2")
    assert loop is not None
    assert loop.reason == "repeated_loop"
    assert advisor.prompts_emitted == 2

    # Cap reached: further signals stay silent.
    assert advisor.observe("no_progress", scope="planner",
                           window="r1") is None
    assert advisor.observe("no_progress", scope="planner",
                           window="r1") is None
    assert advisor.prompts_emitted == 2
    assert len(advisor.history) == 2


def test_worker_loop_guard_injects_reconsideration_and_records_event_once(tmp_path):
    lab = _Lab()
    try:
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Repeat probe", "instruction": "probe once",
                "reason": "exercise loop step-back"}, call_id="p1"),
            text_response("queued"),
            tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
        ], model="planner-model")
        worker = ScriptedProvider(responses=[
            tool_call_response("shell", {"command": "echo same"},
                               call_id="w1"),
            tool_call_response("shell", {"command": "echo same"},
                               call_id="w2"),
            tool_call_response("shell", {"command": "echo same"},
                               call_id="w3"),
            text_response("stopped"),
        ], model="worker-model")
        engine, store = _team(tmp_path, planner, worker, lab.base,
                              workers=1, loop_guard_repeats=2,
                              max_tool_calls=20, max_rounds=2,
                              ttda_enabled=False)
        summary = engine.run()
        step_backs = _events(store, "hunt.step_back")
        assert len(step_backs) == 1
        assert step_backs[0]["reason"] == "repeated_loop"
        assert step_backs[0]["intent_id"] or step_backs[0]["scope"]
        reconsider_calls = [
            call for call in worker.calls
            if any("[step-back reconsideration]" in str(m.get("content", ""))
                   for m in call["messages"])]
        assert len(reconsider_calls) == 1
        # Loop guard still blocks on the third identical call.
        assert any(guard["block"] for guard in summary.loop_guards)
        store.close()
    finally:
        lab.close()


def test_planner_no_progress_injects_reconsideration_and_caps_events(tmp_path):
    lab = _Lab()
    try:
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Idle one", "instruction": "do nothing",
                "reason": "round one"}, call_id="p1"),
            text_response("queued one"),
            tool_call_response("add_intent", {
                "title": "Second surface", "instruction": "check /second",
                "reason": "round two distinct surface"}, call_id="p2"),
            text_response("queued two"),
            tool_call_response("conclude", {"summary": "done"}, call_id="p3"),
        ], model="planner-model")
        worker = ScriptedProvider(responses=[
            text_response("nothing to do") for _ in range(4)
        ], model="worker-model")
        engine, store = _team(tmp_path, planner, worker, lab.base,
                              workers=1, max_no_progress_rounds=4,
                              max_tool_calls=30, max_rounds=3)
        engine.run()
        step_backs = _events(store, "hunt.step_back")
        assert step_backs
        assert all(item["reason"] == "repeated_no_progress"
                   for item in step_backs)
        planner_reconsider = [
            call for call in planner.calls
            if any("[step-back reconsideration]" in str(m.get("content", ""))
                   for m in call["messages"])]
        assert planner_reconsider
        assert len(planner_reconsider) <= 1
        store.close()
    finally:
        lab.close()


def test_normal_run_emits_no_step_back(tmp_path):
    lab = _Lab()
    try:
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Probe", "instruction": "fetch a",
                "reason": "basic probe"}, call_id="p1"),
            text_response("queued"),
            tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
        ], model="planner-model")
        worker = ScriptedProvider(responses=[
            tool_call_response("http_request", {"method": "GET",
                                                "url": lab.base + "/a"},
                               call_id="w1"),
            tool_call_response("add_note", {"text": "observed /a"}, call_id="w2"),
            text_response("done"),
        ], model="worker-model")
        engine, store = _team(tmp_path, planner, worker, lab.base,
                              workers=1, max_tool_calls=20, max_rounds=2)
        engine.run()
        assert _events(store, "hunt.step_back") == []
        store.close()
    finally:
        lab.close()
