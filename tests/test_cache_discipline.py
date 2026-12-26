import copy
import json

from lasr.budget import BudgetLedger
from lasr.engine import (
    COMPACT_LOW_WATER_RATIO,
    CONTEXT_CAP_MAX_TOKENS,
    PROACTIVE_CONTEXT_CAP,
    HuntConfig,
    compact_messages,
    context_cap_chars,
    model_context_window,
    resolve_context_cap_chars,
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
    for name in ("LASR_LLM_MODEL", "LASR_PLANNER_MODEL",
                 "LASR_WORKER_MODEL", "LASR_REVIEWER_MODEL",
                 "LASR_CONTEXT_CHAR_CAP"):
        monkeypatch.delenv(name, raising=False)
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


def test_cap_follows_known_200k_model(monkeypatch):
    monkeypatch.delenv("LASR_CONTEXT_CHAR_CAP", raising=False)
    cfg = HuntConfig(goal="g", context_models=("claude-haiku-4.5",))
    # 70% of 200k tokens = 140k tokens = 560k chars
    assert cfg.effective_context_char_cap == 560_000
    assert cfg.context_char_budget == cfg.proactive_context_cap == 560_000
    assert cfg.context_cap_source == "model"
    # provider-prefixed ids resolve too; smallest known window wins
    assert resolve_context_cap_chars(
        ["openai/kr/claude-haiku-4.5", "gpt-4o"]) == 358_400  # 128k*0.7*4


def test_cap_ceiling_for_1m_window(monkeypatch):
    monkeypatch.delenv("LASR_CONTEXT_CHAR_CAP", raising=False)
    assert model_context_window("gemini-2.5-pro") == 1_000_000
    assert context_cap_chars(1_000_000) == CONTEXT_CAP_MAX_TOKENS * 4
    cfg = HuntConfig(goal="g", model_context_window=1_000_000)
    assert cfg.effective_context_char_cap == 1_600_000


def test_unknown_model_falls_back(monkeypatch):
    monkeypatch.delenv("LASR_CONTEXT_CHAR_CAP", raising=False)
    for name in ("LASR_LLM_MODEL", "LASR_PLANNER_MODEL",
                 "LASR_WORKER_MODEL", "LASR_REVIEWER_MODEL"):
        monkeypatch.delenv(name, raising=False)
    cfg = HuntConfig(goal="g", context_models=("particle-ai/particle-1:free",))
    assert cfg.effective_context_char_cap == PROACTIVE_CONTEXT_CAP
    assert cfg.context_cap_source == "fallback"


def test_env_override_wins_over_model(monkeypatch):
    monkeypatch.setenv("LASR_CONTEXT_CHAR_CAP", "60000")
    cfg = HuntConfig(goal="g", context_models=("claude-haiku-4.5",),
                     model_context_window=1_000_000)
    assert cfg.effective_context_char_cap == 60_000
    assert cfg.context_cap_source == "env"
    # engine-constructor re-derivation must not undo the env cap
    assert cfg.apply_model_context_cap(["gemini-2.5-pro"]) == 60_000


def test_tiny_model_floor_never_exceeds_window(monkeypatch):
    monkeypatch.delenv("LASR_CONTEXT_CHAR_CAP", raising=False)
    assert model_context_window("llama3") == 8_192
    cap = context_cap_chars(8_192)
    assert cap == int(8_192 * 0.85) * 4
    assert cap < 8_192 * 4
    cfg = HuntConfig(goal="g", context_models=("llama3",))
    assert cfg.effective_context_char_cap == cap
