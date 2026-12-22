"""Hermetic tests for P7 runtime primitives and wiring."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.task_runtime import (
    BudgetLimits, CapabilityRegistry, CapabilitySpec, DisposableWorkspace,
    PatchValidationError, ScopedBudget, ScopedBudgetBook, ScopedBudgetExceeded,
    TaskDAG, TaskNode, TaskStateTracker, can_transition, validate_patch,
    validate_task_transition,
)
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor


@pytest.fixture()
def target_server():
    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            payload = json.dumps({"ok": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _reply

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _team(tmp_path, planner, worker, target, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues", target=target,
                        workspace=tmp_path / "ws", mode="team", **overrides)
    return TeamEngine(planner, worker, store, config), store


def test_task_state_machine_rejects_illegal_transitions_and_emits_checkpoints():
    events = []
    tracker = TaskStateTracker("run-1", emit=lambda t, p: events.append((t, p)),
                               clock=lambda: 42.0)
    assert validate_task_transition("pending", "running") == "running"
    with pytest.raises(ValueError):
        validate_task_transition("done", "running")
    with pytest.raises(ValueError):
        validate_task_transition("pending", "done")
    assert not can_transition("cancelled", "pending")
    record = tracker.checkpoint("i1", "Alpha", "pending", "running",
                                attempt=1, reason="claimed")
    assert record.to_state == "running" and record.at == 42.0
    assert events[0][0] == "hunt.checkpoint"
    assert events[0][1]["from_state"] == "pending"
    with pytest.raises(ValueError):
        tracker.checkpoint("i1", "Alpha", "done", "running")
    assert tracker.state("i1") == "running"


def test_scoped_budget_enforces_requests_tokens_time_and_cost():
    clock = [0.0]
    budget = ScopedBudget(
        "provider:demo",
        BudgetLimits(max_requests=1, max_tokens=10, max_seconds=5.0,
                     max_cost_usd=0.5),
        clock=lambda: clock[0])
    budget.reserve(requests=1)
    with pytest.raises(ScopedBudgetExceeded, match="requests"):
        budget.reserve(requests=1)
    budget.record(tokens=6)
    budget.record(tokens=4)
    with pytest.raises(ScopedBudgetExceeded, match="tokens"):
        budget.record(tokens=1)
    cost_budget = ScopedBudget(
        "provider:cost", BudgetLimits(max_cost_usd=0.5), clock=lambda: clock[0])
    cost_budget.record(cost_usd=0.4)
    with pytest.raises(ScopedBudgetExceeded, match="cost_usd"):
        cost_budget.record(cost_usd=0.2)
    clock[0] = 6.0
    with pytest.raises(ScopedBudgetExceeded, match="seconds"):
        budget.check()
    with pytest.raises(ValueError):
        BudgetLimits.from_mapping({"max_seconds": -1})


def test_budget_book_tracks_provider_limits_and_engagement_usage():
    book = ScopedBudgetBook(
        engagement=BudgetLimits(max_requests=2, max_tokens=100),
        providers={"worker-model": {"max_requests": 1, "max_tokens": 50}})
    book.reserve_provider("worker-model", requests=1)
    with pytest.raises(ScopedBudgetExceeded, match="provider:worker-model"):
        book.reserve_provider("worker-model", requests=1)
    book.reserve_provider("planner-model", requests=1)
    book.record_usage("worker-model", tokens=20, cost_usd=0.01)
    summary = book.summary()
    assert summary["engagement"]["requests"] == 2
    assert summary["providers"]["worker-model"]["tokens"] == 20
    with pytest.raises(ScopedBudgetExceeded, match="engagement"):
        book.reserve_provider("planner-model", requests=1)


def test_task_dag_orders_dependencies_and_filters_by_expected_value():
    dag = TaskDAG()
    with pytest.raises(ValueError):
        dag.add(TaskNode("b", "B", depends_on=("missing",)))
    dag.add(TaskNode("a", "A", expected_value=5.0, estimated_cost=1.0))
    dag.add(TaskNode("b", "B", depends_on=("a",), expected_value=0.2,
                     estimated_cost=0.5))
    assert dag.topological_order() == ["a", "b"]
    assert [node.id for node in dag.next_ready()] == ["a"]
    assert dag.nodes["a"].state == "pending"
    dag.nodes["a"].state = "done"
    assert [node.id for node in dag.next_ready()] == ["b"]
    assert TaskDAG.worth_running(dag.nodes["a"])
    assert not TaskDAG.worth_running(dag.nodes["b"])
    with pytest.raises(ValueError):
        dag.add(TaskNode("c", "C", depends_on=("c",)))


def test_patch_validation_containment_and_disposable_workspace(tmp_path):
    ws = DisposableWorkspace(tmp_path / "disposable", authorized=True)
    ws.write_text("src/app.txt", "one\ntwo\n")
    patch = (
        "--- a/src/app.txt\n"
        "+++ b/src/app.txt\n"
        "@@ -1,2 +1,2 @@\n"
        "-one\n"
        "+ONE\n"
        " two\n")
    result = ws.apply_patch(patch)
    assert result["files"] == ["src/app.txt"] and result["applied"]
    assert (tmp_path / "disposable" / "src" / "app.txt").read_text() == "ONE\ntwo\n"
    escape = "--- a/../outside.txt\n+++ b/../outside.txt\n@@ -1 +1 @@\n-a\n+b\n"
    with pytest.raises(PatchValidationError, match="relative"):
        validate_patch(escape, ws.root)
    drift = "--- a/src/app.txt\n+++ b/src/app.txt\n@@ -1 +1 @@\n-missing\n+new\n"
    with pytest.raises(PatchValidationError, match="drift"):
        validate_patch(drift, ws.root, apply=True)
    with pytest.raises(PermissionError):
        DisposableWorkspace(tmp_path / "no", authorized=False)


def test_capability_registry_routes_calls_through_policy_executor(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    workspace = tmp_path / "ws"
    tools = ToolExecutor(store=store, run_id="run-1", workspace=workspace,
                         scope=HuntScope.build("127.0.0.1"),
                         approval_mode="allow")
    registry = CapabilityRegistry(tools)
    registry.register(CapabilitySpec("read_file", "read a workspace file",
                                     read_only=True))
    with pytest.raises(ValueError):
        registry.register(CapabilitySpec("bad", "no policy",
                                         requires_policy=False,
                                         handler=lambda: 1))
    (workspace / "a.txt").write_text("hello", encoding="utf-8")
    result = registry.invoke("read_file", {"path": "a.txt"})
    assert result["content"] == "hello"
    decisions = [e for e in store.list_events(limit=20)
                 if e.event_type == "gate.decision"]
    assert decisions
    store.close()


def test_duplicate_read_action_is_suppressed_without_side_effect(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    workspace = tmp_path / "ws"
    workspace.mkdir(parents=True)
    (workspace / "a.txt").write_text("hello", encoding="utf-8")
    tools = ToolExecutor(store=store, run_id="run-1", workspace=workspace,
                         scope=HuntScope.build("127.0.0.1"),
                         approval_mode="allow")
    first = tools.execute("read_file", {"path": "a.txt"})
    second = tools.execute("read_file", {"path": "a.txt"})
    assert first["content"] == "hello"
    assert second.get("duplicate_suppressed") is True
    assert tools.duplicate_actions.suppressed == 1
    duplicates = [e for e in store.list_events(limit=40)
                  if e.event_type == "hunt.duplicate_action"]
    assert len(duplicates) == 1
    store.close()


def test_team_run_emits_checkpoints_and_blocks_on_per_intent_budget(
        tmp_path, target_server):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Probe", "instruction": "probe then note",
            "reason": "exercise task budget"}, call_id="p1"),
        text_response("queued"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("shell", {"command": "echo one"}, call_id="w1"),
        text_response("should not be called"),
    ], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, target_server,
                          workers=1, max_rounds=1,
                          max_llm_calls_per_intent=1, max_tool_calls=10)
    summary = engine.run()
    assert summary.intents_by_state.get("blocked") == 1
    checkpoints = [e for e in store.list_events(limit=200)
                   if e.event_type == "hunt.checkpoint"]
    transitions = [(e.payload["from_state"], e.payload["to_state"])
                   for e in checkpoints]
    assert ("pending", "running") in transitions
    assert ("running", "blocked") in transitions
    blocked = [e for e in store.list_events(limit=200)
               if e.event_type == "hunt.intent_budget_blocked"]
    assert blocked and "requests" in blocked[0].payload["reason"] or \
        blocked and "budget" in blocked[0].payload["reason"]
    store.close()


def test_team_run_stops_when_provider_request_budget_is_exhausted(
        tmp_path, target_server):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Provider cap", "instruction": "note something",
            "reason": "exercise provider budget"}, call_id="p1"),
        text_response("queued"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "fact one"}, call_id="w1"),
        tool_call_response("add_note", {"text": "fact two"}, call_id="w2"),
        text_response("done"),
    ], model="worker-model")
    engine, store = _team(
        tmp_path, planner, worker, target_server, workers=1, max_rounds=1,
        provider_budgets={"worker-model": {"max_requests": 1}})
    summary = engine.run()
    assert summary.status == "budget_provider"
    assert len(worker.calls) == 1
    provider_summary = summary.runtime["provider_budgets"]["worker-model"]
    assert provider_summary["requests"] == 1
    assert provider_summary["limits"]["max_requests"] == 1
    store.close()

def test_team_wires_task_dag_and_capability_registry(tmp_path, target_server):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Dependent task", "instruction": "record a fact",
            "reason": "exercise task dag", "depends_on": []}, call_id="p1"),
        text_response("queued"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "FACT dag fact"},
                           call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    engine, store = _team(tmp_path, planner, worker, target_server,
                          workers=1, max_rounds=1)
    assert "add_intent" not in engine.capabilities.names()
    summary = engine.run()
    assert summary.intents
    dag_events = [e for e in store.list_events(limit=300)
                  if e.event_type == "hunt.task_dag"]
    assert dag_events and dag_events[-1].payload["nodes"] >= 1
    assert "record_finding" in engine.capabilities.names()
    assert "add_note" in engine.capabilities.names()
    store.close()


def test_disposable_writes_flag_routes_write_file_through_guard(tmp_path,
                                                                target_server):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="g", target=target_server,
                        workspace=tmp_path / "ws", mode="single",
                        disposable_writes=True, max_steps=1,
                        ttda_enabled=False)
    provider = ScriptedProvider(responses=[text_response("done")])
    engine = HuntEngine(provider, store, config)
    assert engine.tools.disposable_workspace is not None
    result = engine.tools.execute("write_file",
                                  {"path": "notes/a.txt", "content": "hi"}, {})
    assert result["path"] == "notes/a.txt"
    assert (tmp_path / "ws" / "notes" / "a.txt").read_text() == "hi"
    store.close()

def test_duplicate_read_cache_invalidated_by_write_and_shell(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    workspace = tmp_path / "ws"
    workspace.mkdir(parents=True)
    (workspace / "a.txt").write_text("old", encoding="utf-8")
    tools = ToolExecutor(store=store, run_id="run-inv", workspace=workspace,
                         scope=HuntScope.build("127.0.0.1"),
                         approval_mode="allow")
    first = tools.execute("read_file", {"path": "a.txt"})
    assert first["content"] == "old"
    duplicate = tools.execute("read_file", {"path": "a.txt"})
    assert duplicate.get("duplicate_suppressed") is True
    written = tools.execute("write_file", {"path": "a.txt", "content": "new"})
    assert written.get("error") is None
    after_write = tools.execute("read_file", {"path": "a.txt"})
    assert after_write.get("duplicate_suppressed") is not True
    assert after_write["content"] == "new"
    # Shell side effects also invalidate cached reads.
    shell = tools.execute("shell", {
        "command": "python3 -c \"open('a.txt','w').write('shell-new')\""})
    assert shell.get("error") is None
    after_shell = tools.execute("read_file", {"path": "a.txt"})
    assert after_shell.get("duplicate_suppressed") is not True
    assert after_shell["content"] == "shell-new"
    store.close()

def test_duplicate_search_trace_cache_invalidated_when_event_seq_changes(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    workspace = tmp_path / "ws"
    tools = ToolExecutor(store=store, run_id="run-trace", workspace=workspace,
                         scope=HuntScope.build("127.0.0.1"),
                         approval_mode="allow")
    tools.execute("add_note", {"text": "first-marker"})
    first = tools.execute("search_trace", {"query": "marker"})
    assert first.get("duplicate_suppressed") is not True
    assert "first-marker" in str(first)
    tools.execute("add_note", {"text": "second-marker"})
    second = tools.execute("search_trace", {"query": "marker"})
    assert second.get("duplicate_suppressed") is not True
    assert "second-marker" in str(second)
    store.close()

def test_capability_registry_invokes_registered_handler(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="run-handler",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build("127.0.0.1"),
                         approval_mode="allow")
    registry = CapabilityRegistry(tools)
    seen = []
    registry.register(CapabilitySpec(
        "custom_cap", "custom capability", requires_policy=True,
        handler=lambda arguments, context: (seen.append((arguments, context))
                                            or {"handled": True,
                                                "arguments": arguments})))
    result = registry.invoke("custom_cap", {"x": 1},
                             context={"role": "tester"})
    assert result == {"handled": True, "arguments": {"x": 1}}
    assert seen == [({"x": 1}, {"role": "tester"})]
    store.close()
