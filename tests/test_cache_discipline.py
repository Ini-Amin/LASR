import copy
import json

from lasr.budget import BudgetLedger
from lasr.engine import (
    COMPACT_LOW_WATER_RATIO,
    PROACTIVE_CONTEXT_CAP,
    HuntConfig,
    compact_messages,
)
from lasr.store import EventStore


def _msgs(n, size=1000):
    out = [{"role": "system", "content": "sys"},
           {"role": "user", "content": "goal"}]
    for i in range(n):
        out.append({"role": "assistant", "content": f"turn {i} " + "a" * size})
        out.append({"role": "tool", "tool_call_id": f"c{i}",
                    "content": f"result {i} " + "b" * size})
    return out


def _size(messages):
    return sum(len(json.dumps(m)) for m in messages)


def test_prefix_byte_stable_below_threshold():
    messages = _msgs(10)
    before = copy.deepcopy(messages)
    for extra in range(5):
        messages.append({"role": "assistant", "content": f"new {extra}"})
        out = compact_messages(messages, budget=320_000)
        assert out[:len(before)] == before
        assert json.dumps(out[:len(before)]) == json.dumps(before)


def test_no_mutation_below_threshold():
    messages = _msgs(3, size=5000)
    snapshot = copy.deepcopy(messages)
    compact_messages(messages, budget=320_000)
    assert messages == snapshot


def test_compaction_lands_at_low_water_and_does_not_retrigger():
    budget = 40_000
    messages = _msgs(30)  # ~62k chars, over budget
    assert _size(messages) > budget
    events = []
    out = compact_messages(messages, budget=budget,
                           on_compaction=events.append)
    assert events and events[-1]["messages_dropped"] > 0
    assert _size(out) <= budget * COMPACT_LOW_WATER_RATIO + 2000
    assert out[0]["content"] == "sys" and out[1]["content"] == "goal"
    # next turns append without re-compacting
    events2 = []
    for i in range(5):
        out.append({"role": "assistant", "content": "x" * 1000})
        out = compact_messages(out, budget=budget,
                               on_compaction=events2.append)
    assert events2 == []


def test_default_cap_is_late_and_env_overridable(monkeypatch):
    assert PROACTIVE_CONTEXT_CAP >= 200_000
    cfg = HuntConfig(goal="g")
    assert cfg.proactive_context_cap == PROACTIVE_CONTEXT_CAP
    assert cfg.context_char_budget == PROACTIVE_CONTEXT_CAP
    monkeypatch.setenv("LASR_CONTEXT_CHAR_CAP", "60000")
    cfg = HuntConfig(goal="g")
    assert cfg.proactive_context_cap == 60_000
    assert cfg.context_char_budget == 60_000


def test_cached_pct_math(tmp_path):
    store = EventStore(str(tmp_path / "lasr.db"))
    ledger = BudgetLedger(store)
    ledger.record("run-1", "p", "m", input_tokens=1000,
                  output_tokens=10, cached_input_tokens=950, cost_usd=0.0)
    ledger.record("run-1", "p", "m", input_tokens=1000,
                  output_tokens=10, cached_input_tokens=850, cost_usd=0.0)
    summary = ledger.summary()
    assert summary["cached_input_tokens"] == 1800
    assert summary["cached_input_pct"] == 90.0
