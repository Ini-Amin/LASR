import pytest

from lasr.tokenizers import (CallableTokenizer, CharacterHeuristicTokenizer,
                             resolve_tokenizer, tokenizer_info)


def test_character_tokenizer_is_explicitly_approximate():
    tokenizer = CharacterHeuristicTokenizer()
    assert tokenizer.exact is False
    assert tokenizer.count("12345678") == 2


def test_callable_tokenizer_is_exact_and_validates_output():
    tokenizer = CallableTokenizer("fake-provider", lambda text: len(text.split()))
    assert tokenizer.exact is True
    assert tokenizer.count("one two three") == 3



def test_resolve_tokenizer_default_and_invalid_specs():
    default = resolve_tokenizer()
    assert default.name == "char/4-approx" and default.exact is False
    assert resolve_tokenizer("char/4-approx").name == "char/4-approx"
    with pytest.raises(ValueError):
        resolve_tokenizer("unknown:thing")
    with pytest.raises(ValueError):
        resolve_tokenizer("tiktoken:")


def test_resolve_tokenizer_auto_is_honest_about_fallback():
    tokenizer = resolve_tokenizer("auto", model="definitely-not-a-model")
    info = tokenizer_info(tokenizer)
    assert info["name"] == tokenizer.name
    assert info["exact"] == tokenizer.exact
    if tokenizer.exact:
        assert tokenizer.name.startswith("tiktoken:")
    else:
        assert info.get("fallback_reason")


def test_exact_tokenizer_wires_into_context_usage_and_chat_fallback():
    from lasr.budget import BudgetLedger
    from lasr.context import ContextCompiler
    from lasr.llm import LLMResponse, parse_chat_response
    from lasr.models import ContextItem
    from lasr.reliability import PriceTable, UsageTracker, estimate_input_tokens
    from lasr.runtime_context import compile_state_buckets
    from lasr.store import EventStore
    import tempfile
    from pathlib import Path

    tokenizer = CallableTokenizer("test-exact", lambda text: max(1, len(text) // 3))
    item = ContextItem(item_id="i1", category="note", content="alpha beta gamma",
                       relevance=1.0, freshness=1.0, confidence=1.0)
    plan = ContextCompiler(tokenizer=tokenizer).compile([item], 100)
    assert plan.tokenizer_name == "test-exact" and plan.tokenizer_exact is True
    _selected, _findings, stats = compile_state_buckets(
        {"facts": [{"id": "f1", "text": "alpha beta gamma"}]}, [],
        char_budget=100, tokenizer=tokenizer)
    assert stats["tokenizer"] == "test-exact" and stats["tokenizer_exact"] is True

    parsed = parse_chat_response({
        "choices": [{"message": {"content": "hello"}}]}, [],
        model="m", tokenizer=tokenizer)
    assert parsed.usage_estimated is True and parsed.input_tokens >= 1

    with tempfile.TemporaryDirectory() as directory:
        store = EventStore(Path(directory) / "lasr.db")
        ledger = BudgetLedger(store)
        tracker = UsageTracker(ledger, "run-t", PriceTable.from_mapping({"models": {}}),
                               store=store, tokenizer=tokenizer)
        messages = [{"role": "user", "content": "hello world"}]
        assert estimate_input_tokens(messages, None, tokenizer=tokenizer) == \
            tokenizer.count(__import__("json").dumps(messages, default=str))
        provider = type("P", (), {"model": "m", "name": "p"})()
        reservation = tracker.begin(provider, messages, None)
        response = LLMResponse(content="ok", input_tokens=5, output_tokens=2,
                               model="m", usage_estimated=True)
        tracker.settle(reservation, provider=provider, response=response,
                       role="worker")
        accounting = tracker.summary()["token_accounting"]
        assert accounting["default_tokenizer"] == "test-exact"
        assert accounting["exact"] is True
        assert ledger.summary(objective_id="run-t")["token_accounting"]["exact"] is True
        store.close()
