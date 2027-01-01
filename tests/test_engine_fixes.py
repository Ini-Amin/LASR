"""Regression tests for the three bugs from the 16 Dec 2026 smol smoke:
browser start race, worker SystemError, duplicate findings/tool burn.
Plus the shared-Camoufox tab pool (one context, flexible tabs).
"""
from __future__ import annotations

import threading
import time

from lasr.browser import BrowserTool, BrowserUnavailable, CamoufoxBackend
from lasr.llm import text_response, tool_call_response
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from test_team import FakeBrowserBackend, _planner, _team, _worker


def _browser(tmp_path, backend=None, factory=None, max_tabs=8):
    store = EventStore(tmp_path / "lasr.db")
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    tool = BrowserTool(store=store, run_id="t", workspace=tmp_path / "ws",
                       scope=HuntScope.build("http://127.0.0.1:9999"),
                       identify=("X-Bug-Bounty", "Ini-Amin"),
                       backend=backend, backend_factory=factory,
                       max_tabs=max_tabs)
    return tool, store


# -- bug 1: single-flight start ---------------------------------------------

def test_concurrent_browser_actions_start_backend_once(tmp_path):
    backend = FakeBrowserBackend()
    real_start = backend.start

    def slow_start(scope, identify, workspace=None):
        time.sleep(0.2)  # widen the race window
        real_start(scope, identify, workspace)

    backend.start = slow_start
    tool, store = _browser(tmp_path, backend=backend)
    results = []

    def act(worker):
        results.append(tool.execute(
            {"action": "goto", "url": "http://127.0.0.1:9999/"},
            {"role": "worker", "worker_id": worker}))

    threads = [threading.Thread(target=act, args=(f"worker-{i}",))
               for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert backend.start_count == 1  # one Camoufox, however many workers
    assert all(r["status"] == 200 for r in results)
    assert len({r["tab_id"] for r in results}) == 4  # a tab each by default
    tool.close()
    store.close()


def test_browser_start_failure_shared_then_retry_succeeds(tmp_path):
    backend = FakeBrowserBackend()
    attempts = {"n": 0}

    def flaky_start(scope, identify, workspace=None):
        attempts["n"] += 1
        time.sleep(0.1)
        if attempts["n"] == 1:
            raise BrowserUnavailable("camoufox fetch needed")
        backend.start_count += 1
        backend.started_with = (scope, identify, workspace)

    backend.start = flaky_start
    tool, store = _browser(tmp_path, backend=backend)
    results = []
    threads = [threading.Thread(
        target=lambda: results.append(tool.execute(
            {"action": "goto", "url": "http://127.0.0.1:9999/"},
            {"role": "worker", "worker_id": "worker-0"})))
        for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # All concurrent waiters share the one failed attempt, no double start.
    assert attempts["n"] == 1
    assert all(r["error"] == "browser_unavailable" for r in results)
    # Not poisoned forever: the next action retries and succeeds.
    ok = tool.execute({"action": "goto", "url": "http://127.0.0.1:9999/"},
                      {"role": "worker", "worker_id": "worker-0"})
    assert ok["status"] == 200 and attempts["n"] == 2
    tool.close()
    store.close()


def test_camoufox_click_waits_for_navigation():
    calls = []

    class FakePlaywrightPage:
        url = "http://127.0.0.1/after"

        def click(self, selector, timeout=None):
            calls.append(("click", selector))

        def wait_for_load_state(self, state, timeout=None):
            calls.append(("wait", state, timeout))

        def title(self):
            return "After"

    backend = CamoufoxBackend()
    result = backend.click(FakePlaywrightPage(), "button.go")
    assert result["url"].endswith("/after")
    assert calls[0] == ("click", "button.go")
    assert calls[1][0] == "wait" and calls[1][1] == "domcontentloaded"


# -- tab pool -----------------------------------------------------------------

def test_tab_pool_open_close_cap_and_routing(tmp_path):
    backend = FakeBrowserBackend()
    tool, store = _browser(tmp_path, backend=backend, max_tabs=2)
    ctx = {"role": "worker", "worker_id": "worker-0"}
    first = tool.execute({"action": "goto", "url": "http://127.0.0.1:9999/a"}, ctx)
    second = tool.execute({"action": "new_tab", "url": "http://127.0.0.1:9999/b"}, ctx)
    assert first["tab_id"] != second["tab_id"]
    assert backend.start_count == 1  # still one context for both tabs
    # Actions route to the named tab, not the current one.
    back = tool.execute({"action": "goto", "url": "http://127.0.0.1:9999/c",
                         "tab_id": first["tab_id"]}, ctx)
    assert back["tab_id"] == first["tab_id"]
    pages = {p.url for p in backend.pages}
    assert "http://127.0.0.1:9999/b" in pages
    assert "http://127.0.0.1:9999/c" in pages
    # Cap: third tab refused until one closes.
    refused = tool.execute({"action": "new_tab"}, ctx)
    assert refused["error"] == "browser_page_limit"
    closed = tool.execute({"action": "close_tab", "tab_id": second["tab_id"]}, ctx)
    assert closed["open_tabs"] == 1
    third = tool.execute({"action": "new_tab"}, ctx)
    assert third["tab_id"] not in {first["tab_id"], second["tab_id"]}
    listed = tool.execute({"action": "list_tabs"}, ctx)
    assert listed["open_tabs"] == 2 and listed["max_tabs"] == 2
    # Shared header/scope were set once on the one context.
    _scope, identify, _ws = backend.started_with
    assert identify == ("X-Bug-Bounty", "Ini-Amin")
    tool.close()
    assert all(p.closed for p in backend.pages)
    store.close()


def test_dead_tab_recreated_transparently(tmp_path):
    backend = FakeBrowserBackend()
    tool, store = _browser(tmp_path, backend=backend)
    ctx = {"role": "worker", "worker_id": "worker-0"}
    first = tool.execute({"action": "goto", "url": "http://127.0.0.1:9999/"}, ctx)
    backend.pages[0].closed = True  # simulate crash/close
    again = tool.execute({"action": "goto", "url": "http://127.0.0.1:9999/x"}, ctx)
    assert again["status"] == 200 and again["tab_id"] == first["tab_id"]
    assert len(backend.pages) == 2 and not backend.pages[1].closed
    tool.close()
    store.close()


# -- bug 2: worker SystemError --------------------------------------------------

def test_worker_systemerror_keeps_writeback_credit(tmp_path):
    def boom(messages, tools):
        raise SystemError("error return without exception set")

    planner = _planner(
        tool_call_response("add_intent", {"title": "Probe",
                                          "instruction": "note then crash",
                                          "reason": "prove write-back credit survives a worker crash"},
                           call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    )
    worker = _worker(
        tool_call_response("add_note", {"text": "fact before crash"}, call_id="w1"),
        boom,
    )
    engine, store = _team(tmp_path, planner, worker, "http://127.0.0.1:9999",
                          workers=1)
    summary = engine.run()
    assert summary.status == "finished"
    # Fact was recorded, so done (not requeued, not done_empty).
    assert summary.intents_by_state == {"done": 1}
    assert summary.intents[0]["facts_written"] == 1
    assert "SystemError" in summary.intents[0]["error"]
    types = [e.event_type for e in store.list_events(limit=200)]
    assert "hunt.worker_error" in types
    assert "hunt.intent_requeued" not in types
    store.close()


# -- bug 3: dedup + per-intent cap ----------------------------------------------

def _executor(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="t", workspace=tmp_path / "ws",
                         scope=HuntScope.build("http://127.0.0.1:9999"))
    return tools, store


XSS = {"title": "Reflected XSS in /search?q=", "severity": "high",
       "evidence": "GET /search?q=<script>alert(1)</script> reflected unescaped",
       "verification_method": "replayed request, payload in response body",
       "verified": True,
       "evidence_quote": "<script>alert(1)</script> reflected unescaped"}


def _xss(store, **overrides):
    """XSS finding args with hash-bound evidence blob in the store."""
    digest = store.put_evidence(
        b"response body: <script>alert(1)</script> reflected unescaped; "
        b"lasr0badc0ffee dialog executed",
        "text/html", run_id="t", tool="http_request", tool_call_id="c1")
    baseline = store.put_evidence(b"baseline response", "text/html",
                                  run_id="t", tool="http_request",
                                  tool_call_id="c-base")
    return {**XSS, "evidence_sha256": digest,
            "caller_privilege": "user", "upstream_verified": True,
            "stubbed_components": [], "negative_control_sha256": baseline,
            **overrides}


def test_duplicate_finding_across_workers_deduped(tmp_path):
    tools, store = _executor(tmp_path)
    first = tools.execute("record_finding", _xss(store),
                          {"role": "worker", "intent_id": "i1"})
    second = tools.execute(
        "record_finding",
        _xss(store, title="Reflected XSS on search parameter q"),
        {"role": "worker", "intent_id": "i2"})
    assert first["status"] == "confirmed" and first["id"]
    assert second["status"] == "duplicate"
    assert second["duplicate_of"] == first["id"]
    assert len(tools.findings) == 1
    assert tools.findings[0]["duplicate_count"] == 1
    assert len(tools.duplicate_findings) == 1
    types = [e.event_type for e in store.list_events(limit=50)]
    assert types.count("hunt.finding") == 1
    assert "hunt.finding_duplicate" in types
    # Duplicate still counts as write-back for the second worker.
    assert tools.count_for_intent("i2") == 1
    store.close()


def test_same_title_different_endpoint_not_deduped(tmp_path):
    tools, store = _executor(tmp_path)
    digest = store.put_evidence(b"q=x reflected unescaped; lasr0badc0ffee "
                                b"dialog executed", "text/html",
                                run_id="t", tool="http_request",
                                tool_call_id="c1")
    baseline = store.put_evidence(b"baseline response", "text/html",
                                  run_id="t", tool="http_request",
                                  tool_call_id="c-base")
    bound = {"evidence_sha256": digest, "evidence_quote": "q=x reflected",
             "caller_privilege": "user", "upstream_verified": True,
             "stubbed_components": [], "negative_control_sha256": baseline}
    tools.execute("record_finding",
                  {"title": "Reflected XSS", "severity": "high", "verified": True,
                   "evidence": "GET /search?q=x reflected",
                   "verification_method": "replay", **bound},
                  {"role": "worker", "intent_id": "i1"})
    other = tools.execute("record_finding",
                          {"title": "Reflected XSS", "severity": "high",
                           "verified": True,
                           "evidence": "GET /profile?q=x reflected",
                           "verification_method": "replay", **bound},
                          {"role": "worker", "intent_id": "i2"})
    assert other["status"] == "confirmed"
    assert len(tools.findings) == 2
    store.close()


def test_held_finding_upgraded_by_verified_duplicate(tmp_path):
    tools, store = _executor(tmp_path)
    held = tools.execute("record_finding",
                         _xss(store, verified=False, verification_method=""),
                         {"role": "worker", "intent_id": "i1"})
    assert held["status"] == "held" and len(tools.held_findings) == 1
    upgrade = tools.execute("record_finding", _xss(store),
                            {"role": "worker", "intent_id": "i2"})
    assert upgrade["status"] == "duplicate"
    assert upgrade["finding_status"] == "confirmed"
    assert len(tools.findings) == 1 and len(tools.held_findings) == 0
    assert tools.findings[0]["id"] == held["id"]
    types = [e.event_type for e in store.list_events(limit=50)]
    assert "hunt.finding_upgraded" in types
    store.close()


def test_per_intent_tool_cap_wraps_up_and_planner_round_two(tmp_path):
    planner = _planner(
        tool_call_response("add_intent", {"title": "Burn",
                                          "instruction": "probe a lot",
                                          "reason": "prove the per-intent tool cap wraps up"},
                           call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "capped"}, call_id="p2"),
    )
    worker = _worker(
        tool_call_response("shell", {"command": "echo one"}, call_id="w1"),
        tool_call_response("shell", {"command": "echo two"}, call_id="w2"),
        # After the cap message the worker wraps up with a write-back.
        tool_call_response("add_note", {"text": "wrapped up at cap"}, call_id="w3"),
        text_response("should not be needed"),
    )
    engine, store = _team(tmp_path, planner, worker, "http://127.0.0.1:9999",
                          workers=1, max_tool_calls_per_intent=2)
    summary = engine.run()
    assert summary.status == "finished"
    assert summary.rounds == 2  # planner got its second round
    assert summary.intents_by_state == {"done": 1}
    assert summary.tool_calls == 3  # 2 probes + 1 write-back, no burn
    # Worker saw the structured wrap-up instruction.
    wrap = [m for call in worker.calls for m in call["messages"]
            if "per-intent tool budget reached" in str(m.get("content", ""))]
    assert wrap
    store.close()
