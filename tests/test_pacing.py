"""Hermetic tests for program-aware pacing, retry/backoff, and block pause."""
from __future__ import annotations

import email.utils
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.pacing import (HostPacer, ProgramGuidelines, parse_retry_after,
                         resolve_guidelines)
from lasr.policy import PolicyGate
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self, routes):
        self.seen: list[str] = []
        self._lock = threading.Lock()
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                with lab._lock:
                    lab.seen.append(self.path)
                    index = len([p for p in lab.seen if p == self.path]) - 1
                route = routes.get(self.path, routes.get("*"))
                if callable(route):
                    route = route(index)
                status, headers, payload = route
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Type", "text/plain")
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


def _fake_clock():
    now = {"t": 0.0}
    sleeps: list[float] = []

    def clock() -> float:
        return now["t"]

    def sleep(seconds: float) -> None:
        sleeps.append(float(seconds))
        now["t"] += float(seconds)

    return clock, sleep, now, sleeps


def _tools(tmp_path, target, *, guidelines, policy=None, pacer=None):
    store = EventStore(tmp_path / "lasr.db")
    if pacer is not None and pacer.store is None:
        pacer.store = store
        pacer.run_id = "pacing01"
    tools = ToolExecutor(
        store=store, run_id="pacing01", workspace=tmp_path / "ws",
        scope=HuntScope.build(target), policy=policy,
        pacing_guidelines=guidelines, pacer=pacer)
    return tools, store


def test_parse_retry_after_seconds_and_http_date():
    assert parse_retry_after("5") == 5.0
    assert parse_retry_after("0") == 0.0
    assert parse_retry_after("-3") == 0.0
    assert parse_retry_after("not-a-date") is None
    assert parse_retry_after(None) is None
    future = time.time() + 12
    header = email.utils.formatdate(future, usegmt=True)
    parsed = parse_retry_after(header, now=time.time())
    assert parsed is not None and 8 <= parsed <= 13


def test_program_guidelines_dynamic_defaults_and_disallowed_scanner():
    default = ProgramGuidelines.default().effective()
    assert default.max_rps == 10.0
    assert default.max_retries == 3
    assert default.pause_on_block is True

    polite = ProgramGuidelines(scanner_allowed=False).effective()
    assert polite.max_rps <= 1.0
    assert polite.burst == 1
    assert polite.max_concurrency == 1
    assert polite.pause_on_block is True
    assert polite.max_retries >= 2
    assert "Scanner/automation disallowed" in polite.prompt_block()

    auto = ProgramGuidelines(automation_allowed=False).effective()
    assert auto.max_rps <= 1.0

    cfg = ProgramGuidelines.from_config({
        "program": {"name": "Acme", "scanner_allowed": False,
                    "max_rps": 5, "pause_seconds": 12},
        "http": {"max_retries": 1, "dedupe_window_seconds": 30},
    }, defaults=ProgramGuidelines.default())
    assert cfg.name == "Acme"
    assert cfg.pause_seconds == 12.0
    assert cfg.dedupe_window_seconds == 30.0
    effective = cfg.effective()
    assert effective.max_rps == 1.0
    assert effective.max_retries == 2
    assert "Acme" in effective.prompt_block()


def test_resolve_guidelines_policy_overrides_config():
    class _Config:
        max_rps = 4.0
        scanner_allowed = True
        automation_allowed = True

    policy = PolicyGate({"program": {"scanner_allowed": False},
                         "http": {"max_rps": 8}})
    resolved = resolve_guidelines(_Config(), policy)
    assert resolved.scanner_allowed is False
    assert resolved.max_rps == 1.0


def test_host_pacer_rate_limit_min_delay_and_retry_backoff():
    clock, sleep, now, sleeps = _fake_clock()
    guidelines = ProgramGuidelines(
        max_rps=2.0, burst=1, max_concurrency=1, max_retries=0,
        block_threshold=0, pause_on_block=False)
    pacer = HostPacer(guidelines, clock=clock, sleep=sleep)
    with pacer.slot("example.test"):
        pass
    assert sleeps == []
    with pacer.slot("example.test"):
        pass
    assert sleeps and abs(sleeps[-1] - 0.5) < 0.01

    clock2, sleep2, _now2, sleeps2 = _fake_clock()
    delay_guidelines = ProgramGuidelines(
        max_rps=0.0, min_delay_ms=100, max_retries=0,
        block_threshold=0, pause_on_block=False)
    pacer2 = HostPacer(delay_guidelines, clock=clock2, sleep=sleep2)
    with pacer2.slot("example.test"):
        pass
    with pacer2.slot("example.test"):
        pass
    assert sleeps2 and abs(sleeps2[-1] - 0.1) < 0.01

    assert pacer.retry_delay("example.test", 1) == 1.0
    assert pacer.retry_delay("example.test", 2) == 2.0
    assert pacer.retry_delay("example.test", 3, retry_after=7.0) == 7.0


def test_block_threshold_pauses_host_and_notifies_operator(tmp_path):
    clock, sleep, _now, _sleeps = _fake_clock()
    guidelines = ProgramGuidelines(
        max_rps=10.0, burst=5, max_retries=0, block_threshold=3,
        pause_on_block=True, pause_seconds=30.0)
    store = EventStore(tmp_path / "lasr.db")
    alerts: list[dict] = []
    pacer = HostPacer(guidelines, store=store, run_id="pacing01",
                      notify=alerts.append, clock=clock, sleep=sleep)
    assert pacer.observe("example.test", 403)["consecutive_blocks"] == 1
    assert pacer.observe("example.test", 403, retry=True)[
        "consecutive_blocks"] == 1
    assert pacer.observe("example.test", 403)["consecutive_blocks"] == 2
    assert pacer.paused("example.test") is None
    info = pacer.observe("example.test", 403)
    assert info["consecutive_blocks"] == 3
    assert info["paused"] is True and info["paused_by_block"] is True
    assert len(alerts) == 1 and alerts[0]["host"] == "example.test"
    assert pacer.paused("example.test")["retry_after_seconds"] == 30.0
    events = [e.event_type for e in store.list_events(limit=200)]
    assert "traffic.block" in events and "traffic.paused" in events
    assert pacer.stats()["hosts"]["example.test"]["total_requests"] == 4
    store.close()


def test_http_retry_honors_retry_after_and_backoff(tmp_path):
    lab = _Lab({"/retry": lambda i: (
        (429, {"Retry-After": "2"}, b"slow") if i == 0 else (200, {}, b"ok")),
        "/backoff": lambda i: (
            (503, {}, b"down") if i < 2 else (200, {}, b"ok"))})
    try:
        clock, sleep, _now, sleeps = _fake_clock()
        guidelines = ProgramGuidelines(
            max_rps=0.0, max_retries=2, backoff_base_seconds=1.0,
            backoff_max_seconds=30.0, respect_retry_after=True,
            block_threshold=0, pause_on_block=False)
        pacer = HostPacer(guidelines, clock=clock, sleep=sleep)
        tools, store = _tools(tmp_path, lab.base, guidelines=guidelines,
                              pacer=pacer)
        out = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/retry"}, {"role": "worker"})
        assert out["status"] == 200 and out["retries"] == 1
        assert out["retry_history"][0]["retry_after_seconds"] == 2.0
        assert out["retry_history"][0]["delay_seconds"] == 2.0
        assert sleeps == [2.0]
        assert lab.seen.count("/retry") == 2

        out2 = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/backoff"}, {"role": "worker"})
        assert out2["status"] == 200 and out2["retries"] == 2
        assert [item["delay_seconds"] for item in out2["retry_history"]] == [
            1.0, 2.0]
        assert sleeps[-2:] == [1.0, 2.0]
        assert lab.seen.count("/backoff") == 3
        events = [e.event_type for e in store.list_events(limit=300)]
        assert events.count("http.retry") == 3
        store.close()
    finally:
        lab.close()


def test_http_block_pause_returns_host_paused_until_expiry(tmp_path):
    lab = _Lab({"*": (403, {}, b"forbidden")})
    try:
        clock, sleep, now, _sleeps = _fake_clock()
        guidelines = ProgramGuidelines(
            max_rps=0.0, max_retries=0, block_threshold=3,
            pause_on_block=True, pause_seconds=30.0)
        alerts: list[dict] = []
        pacer = HostPacer(guidelines, notify=alerts.append,
                          clock=clock, sleep=sleep)
        tools, store = _tools(tmp_path, lab.base, guidelines=guidelines,
                              pacer=pacer)
        for _ in range(3):
            out = tools.execute("http_request", {
                "method": "GET", "url": lab.base + "/x"}, {"role": "worker"})
            assert out["status"] == 403
        assert len(alerts) == 1
        denied = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/x"}, {"role": "worker"})
        assert denied["error"] == "host_paused"
        assert "retry in 30.0s" in denied["message"]
        assert lab.seen.count("/x") == 3
        now["t"] += 31.0
        resumed = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/x"}, {"role": "worker"})
        assert resumed["status"] == 403
        assert lab.seen.count("/x") == 4
        # Still blocked after the pause expires: the half-open probe re-pauses.
        paused_events = [e for e in store.list_events(limit=300)
                         if e.event_type == "traffic.paused"]
        assert len(paused_events) == 2
        assert len(alerts) == 2
        store.close()
    finally:
        lab.close()


def test_get_dedupe_window_reuses_evidence(tmp_path):
    lab = _Lab({"*": (200, {}, b"same")})
    try:
        clock, sleep, now, _sleeps = _fake_clock()
        guidelines = ProgramGuidelines(
            max_rps=0.0, max_retries=0, block_threshold=0,
            pause_on_block=False, dedupe_window_seconds=60.0)
        pacer = HostPacer(guidelines, clock=clock, sleep=sleep)
        tools, store = _tools(tmp_path, lab.base, guidelines=guidelines,
                              pacer=pacer)
        first = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/same"}, {"role": "worker"})
        second = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/same"}, {"role": "worker"})
        assert first["status"] == 200
        assert second.get("_deduped") is True
        assert second["evidence_sha256"] == first["evidence_sha256"]
        assert lab.seen.count("/same") == 1
        events = [e.event_type for e in store.list_events(limit=200)]
        assert "http.deduped" in events
        now["t"] += 61.0
        third = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/same"}, {"role": "worker"})
        assert not third.get("_deduped")
        assert lab.seen.count("/same") == 2
        store.close()
    finally:
        lab.close()


def test_policy_request_cap_stops_retries(tmp_path):
    lab = _Lab({"/retry": lambda i: (
        (429, {"Retry-After": "1"}, b"slow") if i == 0 else (200, {}, b"ok"))})
    try:
        clock, sleep, _now, _sleeps = _fake_clock()
        guidelines = ProgramGuidelines(
            max_rps=0.0, max_retries=2, block_threshold=0,
            pause_on_block=False)
        pacer = HostPacer(guidelines, clock=clock, sleep=sleep)
        policy = PolicyGate({"http": {"max_requests_total": 1}})
        tools, store = _tools(tmp_path, lab.base, guidelines=guidelines,
                              pacer=pacer, policy=policy)
        out = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/retry"}, {"role": "worker"})
        assert out["status"] == 429 and out["retries"] == 0
        assert lab.seen.count("/retry") == 1
        store.close()
    finally:
        lab.close()


def test_team_prompts_include_program_guidelines(tmp_path):
    from lasr.engine import HuntConfig
    from lasr.llm import ScriptedProvider, text_response
    from lasr.team import TeamEngine

    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(
        goal="g", target="http://127.0.0.1:9999", workspace=tmp_path / "ws",
        mode="team", workers=1, max_rounds=1, program_name="Acme",
        scanner_allowed=False, program_guidelines="Only GET; no fuzzing.")
    planner = ScriptedProvider(responses=[text_response("done"),
                                          text_response("done")])
    worker = ScriptedProvider(responses=[])
    engine = TeamEngine(planner, worker, store, config)
    summary = engine.run()
    assert summary.status in {"finished", "no_progress"}
    system = planner.calls[0]["messages"][0]["content"]
    assert "Program guidelines" in system
    assert "Acme" in system
    assert "Scanner/automation disallowed" in system
    assert "Only GET; no fuzzing." in system
    assert summary.runtime["pacing"]["guidelines"]["name"] == "Acme"
    store.close()
