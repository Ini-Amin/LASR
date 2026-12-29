"""Hermetic tests for team mode (planner/worker) and the browser tool."""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.browser import BrowserTool, BrowserUnavailable, CamoufoxBackend
from lasr.cli import resolve_role_models
from lasr.engine import HuntConfig
from lasr.llm import LLMError, ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope


@pytest.fixture()
def target_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            seen.append({"path": self.path, "headers": dict(self.headers)})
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
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def _team(tmp_path, planner, worker, target, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="find and verify issues", target=target,
                        workspace=tmp_path / "ws", mode="team", **overrides)
    return TeamEngine(planner, worker, store, config), store


def _planner(*responses):
    return ScriptedProvider(responses=list(responses), model="planner-model")


def _worker(*responses):
    return ScriptedProvider(responses=list(responses), model="worker-model")


def test_settlement_keeps_paid_response_after_timeout(
        tmp_path, target_server):
    import time
    from types import SimpleNamespace

    from lasr.task_runtime import BudgetLimits
    from lasr.team import _SharedBudget

    target, _seen = target_server
    planner = _planner(text_response("settled summary"))
    engine, store = _team(tmp_path, planner, _worker(), target)
    budget = _SharedBudget(
        max_llm_calls=5, max_tool_calls=5,
        deadline=time.monotonic() - 1.0,
        engagement=BudgetLimits(max_seconds=1e-9))
    summary = SimpleNamespace(status="timeout", error="", final_message="")
    result = engine._settlement_turn(budget, summary)
    assert result["attempted"] is True
    assert result["status"] == "ok"
    assert summary.final_message == "settled summary"
    store.close()


def test_planner_round_cap_scales_with_workers_and_remaining_tools(
        tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Alpha",
                                          "instruction": "note alpha",
                                          "reason": "first slot"}, call_id="p1"),
        tool_call_response("add_intent", {"title": "Beta",
                                          "instruction": "note beta",
                                          "reason": "second slot"}, call_id="p2"),
        tool_call_response("add_intent", {"title": "Gamma",
                                          "instruction": "note gamma",
                                          "reason": "over the round cap"}, call_id="p3"),
        text_response("queued two"),
        tool_call_response("conclude", {"summary": "both done"}, call_id="p4"),
    )
    worker = _worker(
        tool_call_response("add_note", {"text": "fact alpha"}, call_id="w1"),
        text_response("alpha done"),
        tool_call_response("add_note", {"text": "fact beta"}, call_id="w2"),
        text_response("beta done"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_tool_calls=40, max_rounds=2)
    summary = engine.run()
    assert summary.intents_by_state == {"done": 2}
    assert engine.rejected_intents
    assert engine.rejected_intents[0]["reason_code"] == "round_intent_cap"
    planner_prompt = planner.calls[0]["messages"][1]["content"]
    assert "Queue at most 2 new intent" in planner_prompt
    assert "Remaining budget" in planner_prompt
    store.close()


def test_planner_gets_extra_turns_after_search_trace_before_queueing(
        tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        *[tool_call_response("search_trace", {"query": f"state {i}"},
                             call_id=f"s{i}") for i in range(5)],
        tool_call_response("add_intent", {"title": "API check",
                                          "instruction": "GET /api",
                                          "reason": "untested API lead"},
                           call_id="a1"),
        text_response("queued one"),
        tool_call_response("conclude", {"summary": "done"}, call_id="c1"),
    )
    worker = _worker(
        tool_call_response("add_note", {"text": "GET /api observed"},
                           call_id="w1"),
        text_response("done"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_tool_calls=40, max_rounds=2)
    summary = engine.run()
    assert summary.intents_by_state == {"done": 1}
    assert summary.status == "finished"
    store.close()

def test_worker_gets_wrap_up_nudge_before_tool_budget_runs_out(
        tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Wrap",
                                          "instruction": "probe then note",
                                          "reason": "exercise the nudge"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    )
    worker = _worker(
        tool_call_response("shell", {"command": "echo one"}, call_id="w1"),
        tool_call_response("shell", {"command": "echo two"}, call_id="w2"),
        tool_call_response("add_note", {"text": "wrapped up"}, call_id="w3"),
        text_response("done"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_tool_calls_per_intent=3)
    summary = engine.run()
    assert summary.intents_by_state == {"done": 1}
    nudge_calls = [
        call for call in worker.calls
        if any("[budget wrap-up:" in str(m.get("content", ""))
               for m in call["messages"])]
    assert nudge_calls
    # The nudge arrives while a tool call is still available (before call 3).
    assert len(nudge_calls) <= 3
    store.close()


def test_wrap_up_turn_can_record_via_execute_code(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Record at wrap-up",
                                          "instruction": "probe then record",
                                          "reason": "exercise wrap-up recording"},
                           call_id="p1"),
        text_response("queued"),
    )
    worker = _worker(
        tool_call_response("execute_code", {
            "code": f"r = http_request(method='GET', url='{base}/')\n"
                    "print(r.get('status'))"}, call_id="w1"),
        tool_call_response("execute_code", {
            "code": "add_note(text='wrap-up recorded fact', category='note')"},
            call_id="w2"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_tool_calls_per_intent=2, max_rounds=1,
                          ttda_enabled=False)
    summary = engine.run()
    assert summary.intents_by_state == {"done": 1}
    assert summary.blackboard["notes"] == 1
    store.close()


def test_wrap_up_retries_once_after_failed_write_back(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Retry write-back",
                                          "instruction": "record at wrap-up",
                                          "reason": "exercise wrap-up retry"},
                           call_id="p1"),
        text_response("queued"),
    )
    worker = _worker(
        tool_call_response("shell", {"command": "echo probe"}, call_id="w1"),
        tool_call_response("add_note", {
            "text": "qualified fact without evidence", "category": "fact",
            "kind": "fact", "identity": "anonymous"}, call_id="w2"),
        tool_call_response("add_note", {"text": "plain note fallback"},
                           call_id="w3"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_tool_calls_per_intent=1, max_rounds=1)
    summary = engine.run()
    assert summary.intents_by_state == {"done": 1}
    assert summary.blackboard["notes"] == 1
    store.close()


def test_llm_call_event_records_prompt_composition(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Compose",
                                          "instruction": "note it",
                                          "reason": "measure prompt size"},
                           call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    )
    worker = _worker(
        tool_call_response("add_note", {"text": "fact"}, call_id="w1"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_rounds=2)
    engine.run()
    calls = [e.payload for e in store.list_events(limit=500)
             if e.event_type == "hunt.llm_call"]
    assert calls
    for payload in calls:
        for key in ("system_chars", "user_chars", "assistant_chars",
                    "tool_chars", "schema_chars", "total_chars"):
            assert key in payload, payload
        assert payload["total_chars"] >= payload["schema_chars"]
    worker_call = next(c for c in calls if c.get("role") == "worker")
    assert worker_call["schema_chars"] > 0
    assert worker_call["system_chars"] > 0
    store.close()


def test_team_end_to_end_done_and_done_empty(tmp_path, target_server):
    base, seen = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Recon root",
                                          "instruction": "GET / and note what answers",
                                          "reason": "map the root surface first",
                                          "skill": "api-recon"}, call_id="p1"),
        tool_call_response("add_intent", {"title": "Idle intent",
                                          "instruction": "look around",
                                          "reason": "confirm an empty intent is visible"}, call_id="p2"),
        text_response("queued two intents"),
        tool_call_response("conclude", {"summary": "surface covered",
                                        "goal_proven": False}, call_id="p3"),
    )
    worker = _worker(
        tool_call_response("http_request", {"method": "GET", "url": base + "/"}, call_id="w1"),
        tool_call_response("add_note", {"text": "root answers 200 json",
                                        "category": "fact"}, call_id="w2"),
        text_response("recon done, fact recorded"),
        text_response("nothing to report"),  # second intent: zero write-backs
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1)
    summary = engine.run()

    assert summary.status == "finished" and summary.rounds == 2
    assert summary.intents_by_state == {"done": 1, "done_empty": 1}
    assert summary.facts == 1 and summary.final_message == "surface covered"
    assert summary.per_role["planner"]["model"] == "planner-model"
    assert summary.per_role["worker"]["model"] == "worker-model"
    assert summary.per_role["planner"]["llm_calls"] == 4
    assert summary.per_role["worker"]["llm_calls"] == 4
    assert seen[0]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
    # skill named explicitly in the worker prompt for intent 1
    first_worker_system = worker.calls[0]["messages"][0]["content"]
    assert "api-recon" in first_worker_system
    event_types = [e.event_type for e in store.list_events(limit=200)]
    for expected in ("hunt.intent_created", "hunt.intent_claimed",
                     "hunt.intent_completed", "hunt.planner_concluded", "hunt.summary"):
        assert expected in event_types
    completed = [e.payload for e in store.list_events(limit=200)
                 if e.event_type == "hunt.intent_completed"]
    assert {c["status"] for c in completed} == {"done", "done_empty"}
    assert store.verify_chain() == (True, None)
    store.close()


def test_worker_llm_failure_requeues_then_succeeds(tmp_path, target_server):
    base, _ = target_server

    def boom(messages, tools):
        raise LLMError("provider returned HTTP 429 after retries", status=429)

    planner = _planner(
        tool_call_response("add_intent", {"title": "Flaky", "instruction": "note a fact",
                                          "reason": "prove a failed worker requeues"},
                           call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    )
    worker = _worker(
        boom,
        tool_call_response("add_note", {"text": "recovered fact"}, call_id="w1"),
        text_response("done after requeue"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.intents_by_state == {"done": 1}
    assert summary.intents[0]["attempts"] == 2
    assert "hunt.intent_requeued" in [e.event_type for e in store.list_events(limit=200)]
    store.close()


def test_worker_llm_failure_exhausts_requeues(tmp_path, target_server):
    base, _ = target_server

    def boom(messages, tools):
        raise LLMError("provider down", status=503)

    planner = _planner(
        tool_call_response("add_intent", {"title": "Doomed", "instruction": "try",
                                          "reason": "prove exhausted requeues fail"},
                           call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "giving up"}, call_id="p2"),
    )
    worker = _worker(boom, boom, boom)
    engine, store = _team(tmp_path, planner, worker, base, workers=1)
    summary = engine.run()
    assert summary.status == "finished"  # one worker dying does not kill the run
    assert summary.intents_by_state == {"failed": 1}
    assert summary.intents[0]["attempts"] == 3
    store.close()


def test_team_budget_stops(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Spend", "instruction": "request + note",
                                          "reason": "prove the tool budget stops the run"},
                           call_id="p1"),
        text_response("queued"),
    )
    worker = _worker(
        tool_call_response("http_request", {"method": "GET", "url": base + "/"}, call_id="w1"),
        tool_call_response("add_note", {"text": "over budget"}, call_id="w2"),
        text_response("never"),
    )
    engine, store = _team(tmp_path, planner, worker, base, workers=1, max_tool_calls=1)
    summary = engine.run()
    assert summary.status == "budget_tool_calls"
    assert summary.budget_stop_reason == "budget_tool_calls"
    assert summary.tool_calls == 1
    assert summary.intents_by_state == {"pending": 1}  # not silently done
    store.close()

    planner = _planner(
        tool_call_response("add_intent", {"title": "Spend", "instruction": "note",
                                          "reason": "prove the LLM budget stops the run"},
                           call_id="p1"),
        text_response("queued"),
    )
    worker = _worker(text_response("never reached"))
    engine, store = _team(tmp_path / "b", planner, worker, base, workers=1, max_llm_calls=2)
    summary = engine.run()
    assert summary.status == "budget_llm_calls" and summary.llm_calls == 2
    store.close()


def test_parallel_workers_share_store_and_budget(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {"title": "Alpha", "instruction": "note alpha",
                                          "reason": "parallel worker alpha"},
                           call_id="p1"),
        tool_call_response("add_intent", {"title": "Beta", "instruction": "note beta",
                                          "reason": "parallel worker beta"},
                           call_id="p2"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "both done"}, call_id="p3"),
    )
    counters: dict[str, int] = {}
    lock = threading.Lock()

    def worker_turn(messages, tools):
        system = messages[0]["content"]
        title = "Alpha" if "Intent: Alpha" in system else "Beta"
        with lock:
            counters[title] = counters.get(title, 0) + 1
            turn = counters[title]
        if turn == 1:
            return tool_call_response("add_note", {"text": f"fact from {title}"},
                                      call_id=f"w-{title}")
        return text_response(f"{title} done")

    worker = _worker(worker_turn, worker_turn, worker_turn, worker_turn)
    engine, store = _team(tmp_path, planner, worker, base, workers=2)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.intents_by_state == {"done": 2}
    assert summary.facts == 2
    assert store.verify_chain() == (True, None)
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == summary.llm_calls
    store.close()


def test_role_model_routing(monkeypatch):
    args = argparse.Namespace(model=None, planner_model=None, worker_model=None)
    monkeypatch.setenv("LASR_LLM_MODEL", "base-model")
    monkeypatch.delenv("LASR_PLANNER_MODEL", raising=False)
    monkeypatch.delenv("LASR_WORKER_MODEL", raising=False)
    assert resolve_role_models(args) == ("base-model", "base-model")
    monkeypatch.setenv("LASR_PLANNER_MODEL", "planner-env")
    monkeypatch.setenv("LASR_WORKER_MODEL", "worker-env")
    assert resolve_role_models(args) == ("planner-env", "worker-env")
    args.planner_model = "planner-flag"
    args.model = "flag-base"
    assert resolve_role_models(args) == ("planner-flag", "worker-env")


class FakePage:
    def __init__(self, worker_key):
        self.worker_key = worker_key
        self.url = "about:blank"
        self.closed = False


class FakeBrowserBackend:
    """One shared context, many tabs: pages are FakePage handles."""

    def __init__(self):
        self.started_with = None
        self.start_count = 0
        self.pages = []
        self.actions = []

    def start(self, scope, identify, workspace=None):
        self.start_count += 1
        self.started_with = (scope, identify, workspace)

    def new_page(self, worker_key):
        page = FakePage(worker_key)
        self.pages.append(page)
        self.actions.append(("new_page", worker_key))
        return page

    def close_page(self, page):
        page.closed = True
        self.actions.append(("close_page", page.worker_key))

    def page_alive(self, page):
        return not page.closed

    def goto(self, page, url):
        self.actions.append(("goto", url))
        page.url = url
        return {"url": url, "title": "Fake", "status": 200}

    def click(self, page, selector):
        self.actions.append(("click", selector))
        page.url = "http://evil.example.test/landed"
        return {"url": page.url, "title": "Evil"}

    def fill(self, page, selector, value):
        return {"filled": selector}

    def press(self, page, key):
        return {"pressed": key, "url": page.url}

    def text(self, page):
        return "x" * 50_000

    def links(self, page):
        return [{"href": f"http://127.0.0.1/{i}", "text": str(i)} for i in range(300)]

    def forms(self, page):
        return [{"action": "/login", "method": "POST",
                 "inputs": [{"name": "user", "type": "text"}]}]

    def eval(self, page, js):
        return {"js": js}

    def screenshot(self, page):
        return b"\x89PNG-fake-bytes"

    def current_url(self, page):
        return page.url

    def close(self):
        self.actions.append(("close", None))


def _browser_tool(tmp_path, backend=None, factory=None):
    store = EventStore(tmp_path / "lasr.db")
    tool = BrowserTool(store=store, run_id="t", workspace=tmp_path / "ws",
                       scope=HuntScope.build("http://127.0.0.1:9999"),
                       identify=("X-Bug-Bounty", "Ini-Amin"),
                       backend=backend, backend_factory=factory)
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    return tool, store


def test_browser_tool_scope_identify_and_bounds(tmp_path):
    backend = FakeBrowserBackend()
    tool, store = _browser_tool(tmp_path, backend=backend)
    ok = tool.execute({"action": "goto", "url": "http://127.0.0.1:9999/login"},
                      {"role": "worker", "intent_id": "i1"})
    assert ok["status"] == 200 and ok["title"] == "Fake"
    scope, identify, workspace = backend.started_with
    assert workspace == tmp_path / "ws"
    assert identify == ("X-Bug-Bounty", "Ini-Amin")
    assert scope.allows("127.0.0.1")

    denied = tool.execute({"action": "goto", "url": "http://evil.example.test/"})
    assert denied["error"] == "out_of_scope" and denied["denied"]
    assert ("goto", "http://evil.example.test/") not in backend.actions

    text = tool.execute({"action": "text"})
    assert len(text["text"]) == 20_000 and text["truncated"] and text["char_length"] == 50_000
    links = tool.execute({"action": "links"})
    assert len(links["links"]) == 200 and links["total"] == 300 and links["truncated"]
    forms = tool.execute({"action": "forms"})
    assert forms["forms"][0]["inputs"][0]["name"] == "user"

    shot = tool.execute({"action": "screenshot"})
    assert shot["evidence_sha256"] and shot["byte_length"] > 0
    assert (tmp_path / "ws" / shot["path"]).exists()
    assert store.get_evidence(shot["evidence_sha256"]) == b"\x89PNG-fake-bytes"

    clicked = tool.execute({"action": "click", "selector": "a.out"})
    assert clicked["error"] == "out_of_scope"  # landed out of scope

    event_types = [e.event_type for e in store.list_events(limit=200)]
    assert "hunt.browser_navigation" in event_types
    assert "hunt.scope_denied" in event_types
    tool.close()
    store.close()


def test_browser_unavailable_is_structured_error(tmp_path):
    def factory():
        raise BrowserUnavailable("install the optional extra")

    tool, store = _browser_tool(tmp_path, factory=factory)
    result = tool.execute({"action": "goto", "url": "http://127.0.0.1:9999/"})
    assert result["error"] == "browser_unavailable"
    assert "install" in result["message"]
    tool.close()
    store.close()


def test_camoufox_backend_missing_dependency_and_lazy_import():
    import subprocess
    import sys
    # core stays stdlib: importing lasr.browser must not import camoufox/playwright
    probe = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, 'src'); import lasr.browser; "
         "assert 'camoufox' not in sys.modules, 'camoufox imported eagerly'; "
         "assert 'playwright' not in sys.modules, 'playwright imported eagerly'; "
         "print('lazy ok')"],
        capture_output=True, text=True, timeout=30)
    assert probe.returncode == 0, probe.stderr
    try:
        import camoufox  # noqa: F401
    except ImportError:
        backend = CamoufoxBackend()
        assert backend.humanize is True and backend.headless is True
        with pytest.raises(BrowserUnavailable) as excinfo:
            backend.start(HuntScope.build("https://example.test"),
                          ("X-Bug-Bounty", "Ini-Amin"))
        assert "camoufox fetch" in str(excinfo.value)
    else:
        pytest.skip("camoufox installed; missing-dependency path not applicable")


def test_browser_tool_through_worker(tmp_path, target_server):
    base, _ = target_server
    backend = FakeBrowserBackend()
    planner = _planner(
        tool_call_response("add_intent", {"title": "Browse login",
                                          "instruction": "open /login in browser, note forms",
                                          "reason": "inspect the login form in a real browser"},
                           call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "browsed"}, call_id="p2"),
    )
    worker = _worker(
        tool_call_response("browser", {"action": "goto", "url": base + "/login"},
                           call_id="w1"),
        tool_call_response("browser", {"action": "forms"}, call_id="w2"),
        tool_call_response("add_note", {"text": "login form posts user field"}, call_id="w3"),
        text_response("browsed and noted"),
    )
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="browse", target=base, workspace=tmp_path / "ws",
                        mode="team", workers=1)
    engine = TeamEngine(planner, worker, store, config, browser_backend=backend)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.intents_by_state == {"done": 1}
    assert ("goto", base + "/login") in backend.actions
    assert ("close", None) in backend.actions  # engine closed the browser
    store.close()


def test_planner_payload_intent_rejected_without_characterization(
        tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {
            "title": "XSS payload attack on search",
            "instruction": "inject script payload into the q parameter "
                           "and check execution",
            "reason": "reflection sink lead"}, call_id="p1"),
        tool_call_response("conclude", {"summary": "blocked by gate"},
                           call_id="p2"),
    )
    engine, store = _team(tmp_path, planner, _worker(text_response("idle")),
                          base, workers=1, max_rounds=1)
    try:
        summary = engine.run()
        codes = [r.get("reason_code") for r in engine.rejected_intents]
        assert "characterization_required" in codes
        assert summary.intents_by_state.get("done", 0) == 0
    finally:
        store.close()


def test_characterization_fact_satisfies_gate(tmp_path, target_server):
    base, _ = target_server
    engine, store = _team(tmp_path, _planner(text_response("x")),
                          _worker(text_response("x")), base, workers=1)
    try:
        args = {}
        assert engine._characterization_required(
            "XSS payload attack", "inject payload into q", "lead", args)
        assert not engine._characterization_required(
            "Baseline characterization for search",
            "send benign marker and compare raw vs DOM", "gate", args)
        assert not engine._characterization_satisfied(
            "XSS payload attack", f"inject into {base}/search", "lead")
        store.append("hunt.fact", {
            "run_id": engine.run_id, "kind": "characterization",
            "endpoint": f"{base}/search", "marker": "lasr0123abcd",
            "raw_reflected": True, "dom_executed": False,
            "text": "benign marker reflected raw, not executed in DOM"})
        assert engine._characterization_satisfied(
            "XSS payload attack", f"inject into {base}/search", "lead")
    finally:
        store.close()


def test_worker_auto_selects_skill_via_specialist(tmp_path, target_server):
    base, _ = target_server
    planner = _planner(
        tool_call_response("add_intent", {
            "title": "Baseline cross-site scripting reflection check",
            "instruction": "baseline benign marker audit of the reflected "
                           "cross-site scripting sink in the q parameter",
            "reason": "reflection sink lead"}, call_id="p1"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    )
    worker = _worker(text_response("done"))
    engine, store = _team(tmp_path, planner, worker, base, workers=1,
                          max_rounds=1)
    try:
        engine.run()
        contents = []
        for call in worker.calls:
            for msg in call.get("messages") or []:
                contents.append(str(msg.get("content") or ""))
        joined = "\n".join(contents)
        assert "Skill playbook: xss" in joined
        used = [e.payload for e in store.list_events(limit=500)
                if e.event_type == "hunt.skill_used"]
        assert used and used[0].get("found") is True
        assert used[0].get("skill") == "xss"
        assert used[0].get("via") in ("intent", "specialist")
    finally:
        store.close()


def test_characterized_sanitized_rejects_payload_intent(
        tmp_path, target_server):
    base, _ = target_server
    engine, store = _team(tmp_path, _planner(text_response("x")),
                          _worker(text_response("x")), base, workers=1)
    try:
        store.append("hunt.fact", {
            "run_id": engine.run_id, "kind": "characterization",
            "endpoint": f"{base}/search", "marker": "lasr0123abcd",
            "raw_reflected": False, "dom_executed": False,
            "text": "benign marker stripped by server in raw and DOM"})
        allowed, code, message = engine._characterization_gate(
            "XSS payload attack", f"inject into {base}/search",
            "reflection lead", {})
        assert allowed is False
        assert code == "characterized_sanitized"
        assert "WAF-evasion budget" in message
        assert engine._characterization_satisfied(
            "XSS payload attack", f"inject into {base}/search", "lead") is False
    finally:
        store.close()
