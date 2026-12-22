"""Hermetic tests for resource and reliability controls (Task 7)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.budget import BudgetExceeded, BudgetLedger
from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import (LLMError, LLMResponse, ScriptedProvider, text_response,
                      tool_call_response)
from lasr.output import OutputChokePoint
from lasr.providers import ProviderProfile, ProviderStore, resolve_fallback_provider
from lasr.reliability import (CircuitBreaker, CircuitOpenError,
                              ConcurrencyLimitedProvider, DiskBudget,
                              FallbackProvider, PriceTable, UsageTracker,
                              UsageTrackingProvider, provider_health,
                              wrap_provider)
from lasr.store import EventStore
from lasr.team import TeamEngine


@pytest.fixture()
def target_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            seen.append({"method": self.command, "path": self.path,
                         "headers": dict(self.headers), "body": body.decode()})
            payload = json.dumps({"ok": True, "path": self.path,
                                  "echo": body.decode()}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _reply
        do_POST = _reply

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def _digest(path="/"):
    return hashlib.sha256(json.dumps({"ok": True, "path": path,
                                      "echo": ""}).encode()).hexdigest()


def _fail(messages, tools):
    raise LLMError("provider down", status=503)


def test_price_table_exact_prefix_default_and_validation():
    table = PriceTable.from_mapping({
        "models": {
            "gpt-4o": {"input_per_million": 2.0, "output_per_million": 8.0},
            "gpt-4o-mini": {"input_per_million": 0.4, "output_per_million": 1.6},
        },
        "default": {"input_per_million": 1.0, "output_per_million": 2.0},
    })
    cost, priced = table.cost("gpt-4o-2024-08-06", 1_000_000, 1_000_000)
    assert priced and cost == pytest.approx(10.0)
    cost, priced = table.cost("gpt-4o-mini-2024", 1_000_000, 1_000_000)
    assert priced and cost == pytest.approx(2.0)
    cost, priced = table.cost("unknown-model", 1_000_000, 1_000_000)
    assert priced and cost == pytest.approx(3.0)
    assert PriceTable(models={}).cost("unknown", 100, 100) == (0.0, False)
    with pytest.raises(ValueError):
        PriceTable.from_mapping({"models": {"m": {
            "input_per_million": -1, "output_per_million": 1}}})
    with pytest.raises(ValueError):
        PriceTable.from_mapping({"models": {"m": {"input_per_million": 1}}})


def test_usage_tracker_settles_cost_and_enforces_budget(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    ledger = BudgetLedger(store)
    prices = PriceTable.from_mapping({"models": {"gpt-4o": {
        "input_per_million": 2.5, "output_per_million": 10.0,
        "cached_input_per_million": 1.25}}})
    tracker = UsageTracker(ledger, "run-1", prices, max_cost_usd=0.01,
                           store=store)
    provider = ScriptedProvider(model="gpt-4o")
    reservation = tracker.begin(provider, [{"role": "user", "content": "hi"}], None)
    response = LLMResponse(content="ok", input_tokens=1000, output_tokens=100,
                           cached_input_tokens=200, model="gpt-4o")
    settled = tracker.settle(reservation, provider=provider, response=response,
                             role="worker")
    # 800 uncached * 2.5 + 200 cached * 1.25 + 100 output * 10 per million.
    assert settled["cost_usd"] == pytest.approx(0.00325)
    summary = tracker.summary()
    assert summary["cost_usd"] == pytest.approx(0.00325)
    assert summary["priced_calls"] == 1 and summary["unpriced_calls"] == 0
    assert summary["by_role"]["worker"]["calls"] == 1
    assert summary["by_model"]["gpt-4o"]["cost_usd"] == pytest.approx(0.00325)
    assert ledger.summary(objective_id="run-1")["cost_usd"] == pytest.approx(0.00325)
    row = store._db.execute(
        "SELECT cost_usd, metadata_json FROM usage_ledger WHERE objective_id='run-1'"
    ).fetchone()
    assert row["cost_usd"] == pytest.approx(0.00325)
    metadata = json.loads(row["metadata_json"])
    assert metadata["priced"] is True and metadata["role"] == "worker"
    with pytest.raises(BudgetExceeded):
        tracker.begin(provider, [{"role": "user", "content": "x" * 4000}], None)
    assert tracker.budget_exceeded is True
    store.close()


def test_usage_tracker_unpriced_model_fails_closed_only_with_usd_budget(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    ledger = BudgetLedger(store)
    prices = PriceTable(models={})
    provider = ScriptedProvider(model="mystery-model")

    budgeted = UsageTracker(ledger, "run-budgeted", prices,
                            max_cost_usd=0.01, store=store)
    with pytest.raises(BudgetExceeded, match="unpriced"):
        budgeted.begin(provider, [{"role": "user", "content": "hi"}], None)
    assert budgeted.budget_exceeded is True
    assert budgeted.calls == 0
    assert store._db.execute(
        "SELECT COUNT(*) FROM budget_reservations WHERE objective_id='run-budgeted'"
    ).fetchone()[0] == 0

    unbudgeted = UsageTracker(ledger, "run-open", prices, store=store)
    reservation = unbudgeted.begin(provider, [{"role": "user", "content": "hi"}], None)
    response = LLMResponse(content="ok", input_tokens=100, output_tokens=20,
                           model="mystery-model")
    settled = unbudgeted.settle(reservation, provider=provider, response=response,
                                role="single")
    assert settled["priced"] is False and settled["cost_usd"] == 0.0
    summary = unbudgeted.summary()
    assert summary["unpriced_calls"] == 1 and summary["cost_usd"] == 0.0
    assert summary["over_budget"] is False
    store.close()

def test_usage_tracking_provider_releases_reservation_on_failure(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    ledger = BudgetLedger(store)
    prices = PriceTable.from_mapping({"models": {"gpt-4o": {
        "input_per_million": 2.5, "output_per_million": 10.0}}})

    class FailingProvider:
        model = "gpt-4o"
        name = "failing"

        def chat(self, messages, tools=None):
            raise LLMError("boom", status=503)

    tracker = UsageTracker(ledger, "run-2", prices, store=store)
    wrapped = UsageTrackingProvider(FailingProvider(), tracker, role="worker")
    with pytest.raises(LLMError):
        wrapped.chat([{"role": "user", "content": "hi"}], None)
    assert ledger.summary(objective_id="run-2")["cost_usd"] == 0
    row = store._db.execute(
        "SELECT status FROM budget_reservations WHERE objective_id='run-2'"
    ).fetchone()
    assert row["status"] == "released"
    types = [e.event_type for e in store.list_events(limit=100)]
    assert "usage.settlement" in types
    store.close()


def test_disk_budget_status_cleanup_and_spill_gate(tmp_path):
    ws = tmp_path / "ws"
    spill = ws / "spill"
    spill.mkdir(parents=True)
    for index in range(3):
        item = spill / f"s{index}.json"
        item.write_bytes(b"x" * (10 + index))
        os.utime(item, (100 + index, 100 + index))
    temp = spill / ".spill-left"
    temp.write_bytes(b"temp")
    os.utime(temp, (0, 0))
    stale = ws / "old.tmp"
    stale.write_bytes(b"old")
    os.utime(stale, (0, 0))

    budget = DiskBudget(ws, max_spill_files=1, stale_tmp_seconds=1)
    status = budget.status()
    assert status.spill_files == 4 and status.workspace_bytes > 0
    # A spill file another worker is still writing must survive cleanup.
    active = spill / ".spill-active"
    active.write_bytes(b"writing")
    removed = budget.cleanup()
    assert removed["files"] == 4
    assert active.exists()
    active.unlink()
    assert sorted(p.name for p in spill.iterdir()) == ["s2.json"]
    assert not stale.exists()

    fresh = tmp_path / "fresh"
    fresh.mkdir()
    (fresh / "a.bin").write_bytes(b"x" * 100)
    limited = DiskBudget(fresh, max_workspace_bytes=150)
    assert limited.status().workspace_bytes == 100
    assert not limited.status().over_budget
    assert limited.allow_spill(50) is True
    assert limited.allow_spill(51) is False
    assert DiskBudget(fresh, max_workspace_bytes=50).status().over_budget is True


def test_output_choke_point_skips_spill_under_disk_budget(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    budget = DiskBudget(ws, max_workspace_bytes=5)
    output = OutputChokePoint(ws, spill_threshold=10, disk_budget=budget)
    result = output.process_result({"data": "x" * 100}, tool="http_request")
    assert result["_spill"]["skipped"] is True
    assert result["_spill"]["path"] == ""
    assert result["_spill"]["reason"] == "disk_budget"
    assert not any((ws / "spill").iterdir())

    generous = OutputChokePoint(ws, spill_threshold=10,
                                disk_budget=DiskBudget(ws, max_workspace_bytes=10_000))
    written = generous.process_result({"data": "x" * 100}, tool="http_request")
    assert written["_spill"].get("skipped") is not True
    assert (ws / written["_spill"]["path"]).is_file()


def test_concurrency_limited_provider_bounds_parallel_calls():
    class SlowProvider:
        model = "slow"
        name = "slow"

        def __init__(self):
            self.active = 0
            self.max_active = 0
            self.lock = threading.Lock()

        def chat(self, messages, tools=None):
            with self.lock:
                self.active += 1
                self.max_active = max(self.max_active, self.active)
            time.sleep(0.02)
            with self.lock:
                self.active -= 1
            return LLMResponse(content="ok", model="slow")

    raw = SlowProvider()
    limited = ConcurrencyLimitedProvider(raw, 2)
    threads = [threading.Thread(target=lambda: limited.chat([], None))
               for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert raw.max_active == 2
    stats = limited.stats()
    assert stats["calls"] == 6 and stats["max_active"] == 2
    assert stats["max_concurrency"] == 2


def test_circuit_breaker_half_open_and_fallback_provider():
    now = [0.0]
    breaker = CircuitBreaker(failure_threshold=2, cooldown_seconds=10,
                             clock=lambda: now[0])
    assert breaker.allow() is True
    breaker.record_failure()
    assert breaker.allow() is True
    breaker.record_failure()
    assert breaker.state == "open" and breaker.allow() is False
    now[0] = 10.0
    assert breaker.allow() is True and breaker.state == "half_open"
    assert breaker.allow() is False  # one probe in flight
    breaker.record_success()
    assert breaker.state == "closed" and breaker.allow() is True

    events = []
    primary = ScriptedProvider(responses=[_fail, _fail], model="primary")
    fallback = ScriptedProvider(responses=[text_response("fb1"),
                                           text_response("fb2")],
                                model="fallback")
    provider = FallbackProvider(
        primary, fallback,
        breaker=CircuitBreaker(failure_threshold=1, cooldown_seconds=100),
        on_event=lambda event, payload: events.append((event, payload)))
    assert provider.chat([{"role": "user", "content": "hi"}], None).content == "fb1"
    assert provider.chat([{"role": "user", "content": "hi"}], None).content == "fb2"
    stats = provider.stats()
    assert stats["primary_failures"] == 1
    assert stats["fallback_calls"] == 2
    assert stats["breaker"]["state"] == "open"
    names = [event for event, _ in events]
    assert "provider.primary_failed" in names
    assert "provider.circuit_open" in names
    assert names.count("provider.fallback_used") == 2


def test_fallback_provider_without_fallback_raises_circuit_open():
    primary = ScriptedProvider(responses=[_fail, _fail], model="primary")
    provider = FallbackProvider(
        primary, None,
        breaker=CircuitBreaker(failure_threshold=1, cooldown_seconds=100))
    with pytest.raises(LLMError):
        provider.chat([{"role": "user", "content": "hi"}], None)
    with pytest.raises(CircuitOpenError):
        provider.chat([{"role": "user", "content": "hi"}], None)


def test_wrap_provider_and_provider_health():
    raw = ScriptedProvider(responses=[text_response("ok")], model="m")
    wrapped = wrap_provider(
        raw, max_concurrency=2, enable_breaker=True,
        breaker=CircuitBreaker(failure_threshold=2))
    health = provider_health(wrapped)
    assert health["concurrency"]["max_concurrency"] == 2
    assert health["has_fallback"] is False
    assert health["model"] == "m"
    assert health["breaker"]["failure_threshold"] == 2


def test_engine_records_usd_cost_and_budget_stop(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[
        LLMResponse(content="done", input_tokens=1000, output_tokens=100,
                    model="gpt-4o")], model="gpt-4o")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="cost", target=base, workspace=tmp_path / "ws",
                        max_steps=3, max_llm_calls=3, max_cost_usd=1.0,
                        settlement_enabled=False)
    summary = HuntEngine(provider, store, config).run()
    assert summary.status == "finished"
    assert summary.cost_usd == pytest.approx(0.0035)
    assert summary.usd["priced_calls"] == 1
    assert summary.usd["by_model"]["gpt-4o"]["cost_usd"] == pytest.approx(0.0035)
    row = store._db.execute(
        "SELECT cost_usd, metadata_json FROM usage_ledger").fetchone()
    assert row["cost_usd"] == pytest.approx(0.0035)
    metadata = json.loads(row["metadata_json"])
    assert metadata["priced"] is True and metadata["role"] == "single"
    store.close()

    provider = ScriptedProvider(responses=[
        LLMResponse(content="never", input_tokens=10, output_tokens=5,
                    model="gpt-4o")], model="gpt-4o")
    store = EventStore(tmp_path / "lasr2.db")
    config = HuntConfig(goal="cost stop", target=base, workspace=tmp_path / "ws2",
                        max_steps=2, max_llm_calls=2, max_cost_usd=0.0,
                        settlement_enabled=False)
    summary = HuntEngine(provider, store, config).run()
    assert summary.status == "budget_cost_usd"
    assert summary.llm_calls == 0
    assert summary.usd["budget_exceeded"] is True
    assert any(d["reason"] == "cost_budget_exceeded"
               for d in summary.degradations)
    store.close()


def test_engine_settlement_turn_after_unclean_stop(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "observed fact"}, call_id="c1"),
        text_response("settled summary"),
    ], model="gpt-4o")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="settle", target=base, workspace=tmp_path / "ws",
                        max_steps=1, max_llm_calls=2, settlement_enabled=True)
    summary = HuntEngine(provider, store, config).run()
    assert summary.status == "budget_steps"
    assert summary.settlement["attempted"] is True
    assert summary.settlement["status"] == "ok"
    assert summary.final_message == "settled summary"
    assert summary.llm_calls == 2
    assert summary.input_tokens == 20 and summary.output_tokens == 10
    types = [e.event_type for e in store.list_events(limit=200)]
    assert "hunt.settlement" in types and types[-1] == "hunt.summary"
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == 2
    store.close()


def test_engine_fallback_provider_used_and_degraded(tmp_path, target_server):
    base, _ = target_server
    primary = ScriptedProvider(responses=[_fail], model="primary-model")
    fallback = ScriptedProvider(responses=[text_response("from fallback")],
                                model="fallback-model")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="fallback", target=base, workspace=tmp_path / "ws",
                        max_steps=2, max_llm_calls=2,
                        circuit_failure_threshold=1,
                        settlement_enabled=False)
    summary = HuntEngine(primary, store, config,
                         fallback_provider=fallback).run()
    assert summary.status == "finished"
    assert summary.final_message == "from fallback"
    assert summary.degraded is True
    assert summary.provider_health["fallback_calls"] == 1
    assert summary.provider_health["has_fallback"] is True
    assert summary.provider_health["breaker"]["state"] == "open"
    types = [e.event_type for e in store.list_events(limit=200)]
    for expected in ("provider.primary_failed", "provider.circuit_open",
                     "provider.fallback_used"):
        assert expected in types
    reasons = {d["reason"] for d in summary.degradations}
    assert "provider.fallback_used" in reasons
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == 1
    store.close()


def test_engine_disk_pressure_skips_reviewer_and_records_disk_events(
        tmp_path, target_server):
    base, _ = target_server
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "big.bin").write_bytes(b"x" * 100)
    provider = ScriptedProvider(responses=[
        tool_call_request(base + "/"),
        tool_call_response("record_finding", {
            "title": "Root issue", "severity": "medium", "verified": True,
            "evidence": "root returned ok", "verification_method": "replay",
            "evidence_sha256": _digest("/"),
            "evidence_quote": '"ok": true',
            "caller_privilege": "anonymous", "upstream_verified": True,
            "stubbed_components": [],
            "negative_control_sha256": hashlib.sha256(
                b"baseline").hexdigest()}, call_id="c2"),
        text_response("done"),
    ], model="worker-model")
    reviewer = ScriptedProvider(responses=[text_response("review")],
                                model="reviewer-model")
    store = EventStore(tmp_path / "lasr.db")
    store.put_evidence(b"baseline", "text/plain")
    config = HuntConfig(goal="disk pressure", target=base, workspace=ws,
                        max_steps=5, max_llm_calls=5,
                        max_workspace_bytes=10, max_db_bytes=None,
                        settlement_enabled=False)
    summary = HuntEngine(provider, store, config,
                         reviewer_provider=reviewer).run()
    assert summary.status == "finished"
    assert summary.disk["over_budget"] is True
    assert summary.degraded is True
    assert reviewer.calls == []
    reasons = [(d["reason"], d["action"]) for d in summary.degradations]
    assert ("disk_budget_exceeded", "skip_reviewer") in reasons
    disk_events = [e for e in store.list_events(limit=200)
                   if e.event_type == "hunt.disk"]
    assert [e.payload["stage"] for e in disk_events] == ["start", "end"]
    assert disk_events[-1].payload["status"]["over_budget"] is True
    store.close()


def tool_call_request(url):
    return tool_call_response("http_request", {"method": "GET", "url": url},
                              call_id="c1")


def test_team_settlement_turn_and_usd_ledger(tmp_path, target_server):
    base, _ = target_server
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Note fact", "instruction": "record a fact",
            "reason": "prove team settlement"}, call_id="p1"),
        text_response("queued"),
        text_response("settled team summary"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "observed fact"}, call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="team settle", target=base,
                        workspace=tmp_path / "ws", mode="team",
                        max_rounds=1, workers=1, max_llm_calls=10,
                        max_tool_calls=10, settlement_enabled=True)
    summary = TeamEngine(planner, worker, store, config).run()
    assert summary.status == "budget_rounds"
    assert summary.settlement["attempted"] is True
    assert summary.settlement["status"] == "ok"
    assert summary.final_message == "settled team summary"
    assert summary.llm_calls == 5
    assert summary.usd["calls"] == 5
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == 5
    types = [e.event_type for e in store.list_events(limit=300)]
    assert "hunt.settlement" in types and types[-1] == "hunt.summary"
    assert summary.provider_health["planner"]["concurrency"]["max_concurrency"] == 4
    store.close()


def test_team_fallback_provider_and_provider_health(tmp_path, target_server):
    base, _ = target_server
    primary = ScriptedProvider(responses=[_fail], model="planner-primary")
    fallback = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Note fact", "instruction": "record a fact",
            "reason": "prove planner fallback"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-fallback")
    worker = ScriptedProvider(responses=[
        tool_call_response("add_note", {"text": "observed fact"}, call_id="w1"),
        text_response("done"),
    ], model="worker-model")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="team fallback", target=base,
                        workspace=tmp_path / "ws", mode="team",
                        max_rounds=2, workers=1, max_llm_calls=10,
                        max_tool_calls=10, circuit_failure_threshold=1,
                        settlement_enabled=False)
    summary = TeamEngine(primary, worker, store, config,
                         fallback_provider=fallback).run()
    assert summary.status == "finished"
    assert summary.degraded is True
    planner_health = summary.provider_health["planner"]
    assert planner_health["fallback_calls"] == 3
    assert planner_health["primary_failures"] == 1
    assert planner_health["breaker"]["state"] == "open"
    assert summary.provider_health["worker"]["breaker"]["state"] == "closed"
    types = [e.event_type for e in store.list_events(limit=300)]
    assert "provider.circuit_open" in types
    assert types.count("provider.fallback_used") == 3
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == 5
    store.close()


def test_resolve_fallback_provider_profile_and_env(tmp_path):
    store = ProviderStore(tmp_path / "providers.json")
    store.add(ProviderProfile(name="fb", base_url="http://fb.test/v1",
                              model="fb-model", api_key="fb-secret"))
    args = argparse.Namespace(fallback_provider="fb", fallback_model=None,
                              fallback_base_url=None)
    spec = resolve_fallback_provider(args, env={}, store=store)
    assert spec.base_url == "http://fb.test/v1"
    assert spec.model == "fb-model"
    assert spec.api_key == "fb-secret"
    assert spec.source == "fallback_profile"

    args = argparse.Namespace(fallback_provider=None, fallback_model=None,
                              fallback_base_url=None)
    spec = resolve_fallback_provider(args, env={
        "LASR_FALLBACK_BASE_URL": "http://env.test/v1",
        "LASR_FALLBACK_MODEL": "env-model",
        "LASR_FALLBACK_API_KEY": "env-key"}, store=store)
    assert spec.base_url == "http://env.test/v1"
    assert spec.model == "env-model"
    assert spec.api_key == "env-key"
    assert spec.source == "fallback_env"

    args = argparse.Namespace(fallback_provider=None, fallback_model="m",
                              fallback_base_url=None)
    with pytest.raises(ValueError):
        resolve_fallback_provider(args, env={}, store=store)


def test_cli_usage_cleanup_and_hunt_flags(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    BudgetLedger(store).record(
        "run-cli", "provider", "gpt-4o", input_tokens=1000,
        output_tokens=100, cost_usd=0.0035,
        metadata={"role": "single"})
    store.close()

    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "usage", "--db", str(db), "--json"],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["calls"] == 1
    assert payload["cost_usd"] == pytest.approx(0.0035)

    ws = tmp_path / "ws"
    spill = ws / "spill"
    spill.mkdir(parents=True)
    for index in range(3):
        item = spill / f"s{index}.json"
        item.write_bytes(b"x" * 10)
        os.utime(item, (100 + index, 100 + index))
    (ws / "old.tmp").write_bytes(b"old")
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "cleanup", str(ws),
         "--max-spill-files", "1", "--stale-tmp-seconds", "0", "--json"],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["removed"]["files"] == 3
    assert payload["status"]["spill_files"] == 1
    assert not (ws / "old.tmp").exists()

    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "hunt", "--help"],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    for flag in ("--max-cost-usd", "--prices-file", "--max-workspace-bytes",
                 "--settlement", "--provider-max-concurrency",
                 "--provider-max-rpm",
                 "--circuit-failure-threshold", "--fallback-provider"):
        assert flag in proc.stdout
