"""Runtime wiring tests: ContextCompiler, extractive compaction, token accounting."""
from __future__ import annotations

import json

from lasr.budget import BudgetLedger
from lasr.context import ContextCompiler
from lasr.engine import HuntConfig, HuntEngine, compact_messages
from lasr.llm import (LLMResponse, ScriptedProvider, text_response,
                      tool_call_response)
from lasr.reliability import PriceTable, UsageTracker, estimate_input_tokens
from lasr.runtime_context import (COMPILED_STATE_PREFIX, compile_state_buckets,
                                  critical_tokens)
from lasr.store import EventStore
from lasr.team import Intent, TeamEngine

TARGET = "http://127.0.0.1:9"


def _team(tmp_path, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    planner = ScriptedProvider(responses=[text_response("noop")])
    worker = ScriptedProvider(responses=[text_response("noop")])
    config = HuntConfig(goal="find and verify issues", target=TARGET,
                        workspace=tmp_path / "ws", mode="team", **overrides)
    return TeamEngine(planner, worker, store, config), store


def test_default_compiler_tokenizer_is_honest_char_heuristic():
    compiler = ContextCompiler()
    assert compiler.tokenizer.name == "char/4-approx"
    assert compiler.tokenizer.exact is False


def test_team_snapshot_uses_context_compiler_and_records_event(tmp_path):
    engine, store = _team(tmp_path, snapshot_char_cap=12_000)
    board = engine._blackboard()
    board.add_fact("FACT alpha endpoint /rest/admin returns 200")
    board.add_fact("FACT beta endpoint /api/Products returns 200",
                   confidence="inferred")
    intent = Intent(id="intent-a", title="Alpha", instruction="check alpha")
    snapshot = json.loads(engine._state_snapshot(intent))
    plan = snapshot["context_plan"]
    assert plan["method"] == "ContextCompiler"
    assert plan["tokenizer"] == "char/4-approx"
    assert plan["tokenizer_exact"] is False
    texts = [f["text"] for f in snapshot["facts"]]
    assert any("FACT alpha endpoint" in text for text in texts)
    emitted = json.loads(engine._state_snapshot(intent, emit_event=True))
    assert emitted["context_plan"]["selected"] >= 1
    events = [e for e in store.list_events(limit=200)
              if e.event_type == "context.compiled"]
    assert events and events[-1].payload["role"] == "worker"
    assert events[-1].payload["intent_id"] == "intent-a"
    store.close()


def test_team_snapshot_compiler_drops_low_value_facts_under_cap(tmp_path):
    engine, store = _team(tmp_path, snapshot_char_cap=1_000)
    board = engine._blackboard()
    for index in range(8):
        board.add_fact(f"FACT-{index} " + ("detail " * 40))
    intent = Intent(id="intent-a", title="Alpha", instruction="check alpha")
    snapshot = json.loads(engine._state_snapshot(intent))
    plan = snapshot["context_plan"]
    assert plan["omitted"] > 0
    assert len(snapshot["facts"]) < 8
    store.close()


def test_compile_state_buckets_keeps_mandatory_delta_entries():
    buckets = {
        "facts": [{"id": "f1", "kind": "fact", "text": "fact one " * 20}],
        "delta": [{"id": f"d{i}", "kind": "fact", "text": f"delta {i} " * 20}
                  for i in range(5)],
    }
    selected, _findings, plan = compile_state_buckets(
        buckets, [], char_budget=120, mandatory_buckets={"delta"})
    assert len(selected["delta"]) == 5
    assert plan["over_budget"] is True
    assert any("mandatory context exceeds" in w for w in plan["warnings"])


def test_compile_state_buckets_keeps_entries_with_unresolved_refs():
    buckets = {
        "facts": [{
            "id": "f1", "kind": "fact", "text": "FACT kept despite refs",
            "refs": ["event:not-a-bucket-entry", "evidence:sha"],
        }],
    }
    selected, _findings, plan = compile_state_buckets(
        buckets, [], char_budget=2000)
    assert [entry["id"] for entry in selected["facts"]] == ["f1"]
    assert not plan["warnings"]


def test_single_engine_injects_compiled_state_from_notes(tmp_path):
    provider = ScriptedProvider(responses=[
        tool_call_response("add_note",
                           {"text": "FACT alpha endpoint /rest/admin returns 200",
                            "kind": "fact"}, call_id="n1"),
        text_response("done"),
    ])
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(goal="g", target=TARGET, workspace=tmp_path / "ws",
                        max_steps=4, max_tool_calls=4)
    summary = HuntEngine(provider, store, config).run()
    assert summary.status == "finished"
    second_call = json.dumps(provider.calls[1]["messages"])
    assert COMPILED_STATE_PREFIX in second_call
    assert "/rest/admin" in second_call
    events = [e for e in store.list_events(limit=200)
              if e.event_type == "context.compiled"]
    assert events and events[-1].payload["role"] == "single"
    assert events[-1].payload["method"] == "ContextCompiler"
    store.close()


def test_extractive_compaction_digest_measures_fact_retention():
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "goal"},
    ]
    for index in range(6):
        messages.append({
            "role": "assistant", "content": None,
            "tool_calls": [{"id": f"c{index}", "type": "function",
                            "function": {"name": "http_request",
                                         "arguments": "{}"}}],
        })
        messages.append({
            "role": "tool", "tool_call_id": f"c{index}",
            "content": f"FACT {index} endpoint /rest/admin/{index} status 200 "
                       + ("x" * 400),
        })
    messages.append({"role": "assistant", "content": "done"})
    captured = []
    compacted = compact_messages(messages, budget=1500,
                                 on_compaction=captured.append)
    assert compacted[0]["role"] == "system"
    assert compacted[1]["content"] == "goal"
    notice = compacted[2]["content"]
    assert "context compacted" in notice
    assert "DERIVED DIGEST" in notice
    assert captured
    info = captured[-1]
    assert info["messages_dropped"] > 0
    assert info["source_ids"]
    assert info["critical_terms_before"] > 0
    assert info["critical_terms_retained"] >= 1
    assert info["retention_ratio"] > 0
    assert sum(len(json.dumps(m)) for m in compacted) <= 2200
    # The digest preserves at least one critical fact token verbatim.
    assert critical_tokens(notice) & {
        f"/rest/admin/{i}" for i in range(6)} or "200" in notice


def test_engine_compact_records_context_compacted_event(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    provider = ScriptedProvider(responses=[text_response("ok")])
    config = HuntConfig(goal="g", target=TARGET, workspace=tmp_path / "ws",
                        context_char_budget=2000)
    engine = HuntEngine(provider, store, config)
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "goal"},
    ]
    for index in range(8):
        messages.append({"role": "tool", "tool_call_id": f"c{index}",
                         "content": f"FACT-{index} /rest/admin status 200 "
                                    + ("y" * 300)})
    messages.append({"role": "assistant", "content": "done"})
    engine._compact(messages)
    events = [e for e in store.list_events(limit=200)
              if e.event_type == "context.compacted"]
    assert events and events[-1].payload["retention_ratio"] >= 0
    store.close()


def test_usage_tracker_records_estimate_delta_and_diagnostics(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    ledger = BudgetLedger(store)
    prices = PriceTable.from_mapping({"models": {"gpt-4o": {
        "input_per_million": 2.5, "output_per_million": 10.0}}})
    tracker = UsageTracker(ledger, "run-b", prices, store=store)
    provider = ScriptedProvider(model="gpt-4o")
    messages = [{"role": "user", "content": "hello world " * 20}]
    est = estimate_input_tokens(messages, None)
    reservation = tracker.begin(provider, messages, None)
    response = LLMResponse(content="ok", input_tokens=1000, output_tokens=100,
                           cached_input_tokens=0, model="gpt-4o",
                           usage_estimated=False)
    tracker.settle(reservation, provider=provider, response=response,
                   role="worker")
    row = store._db.execute(
        "SELECT metadata_json FROM usage_ledger WHERE objective_id='run-b'"
    ).fetchone()
    meta = json.loads(row["metadata_json"])
    assert meta["usage_estimated"] is False
    assert meta["provider_usage_reported"] is True
    assert meta["tokenizer"] == "char/4-approx"
    assert meta["estimated_input_tokens"] == est
    assert meta["estimate_delta_input"] == 1000 - est
    summary = tracker.summary()
    accounting = summary["token_accounting"]
    assert accounting["status"] == "provider_reported"
    assert accounting["exact"] is False
    assert accounting["provider_reported_calls"] == 1
    assert accounting["input_estimate_abs_delta"] == abs(1000 - est)
    ledger_summary = ledger.summary(objective_id="run-b")
    assert ledger_summary["token_accounting"]["status"] == "provider_reported"

    reservation = tracker.begin(provider, messages, None)
    estimated_response = LLMResponse(content="ok", input_tokens=250,
                                     output_tokens=50, model="gpt-4o",
                                     usage_estimated=True)
    tracker.settle(reservation, provider=provider,
                   response=estimated_response, role="worker")
    accounting = tracker.summary()["token_accounting"]
    assert accounting["status"] == "mixed_estimated"
    assert accounting["estimated_calls"] == 1
    store.close()


def test_compile_state_buckets_hybrid_hashing_retrieval_active():
    buckets = {"notes": [
        {"id": "a", "text": "tls certificate expiry on admin endpoint"},
        {"id": "b", "text": "admin endpoint returns 403 waf blocked"},
        {"id": "c", "text": "unrelated cooking recipe for pasta"},
    ]}
    _sel, _findings, stats = compile_state_buckets(
        buckets, [], char_budget=400,
        query="admin endpoint tls certificate audit")
    assert stats["retrieval"] == "hybrid-hashing"
    _sel2, _f2, stats2 = compile_state_buckets(buckets, [], char_budget=400)
    assert stats2["retrieval"] == "none"
