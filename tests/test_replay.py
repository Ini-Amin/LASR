from lasr.context import ContextCompiler
from lasr.models import ContextItem
from lasr.replay import replay_context, write_context_replay


def test_context_replay_is_deterministic(tmp_path):
    items = [
        ContextItem("scope", "constraint", "authorized scope only", mandatory=True, trust="operator"),
        ContextItem("proof", "evidence", "recorded source evidence", relevance=0.9, confidence=0.95),
        ContextItem("old", "history", "unrelated historical note", relevance=0.1, freshness=0.2),
    ]
    compiler = ContextCompiler()
    plan = compiler.compile(items, 250)
    path = write_context_replay(tmp_path / "replay.json", query="source evidence", items=items, plan=plan,
                                diversity_lambda=compiler.diversity_lambda)
    replayed = replay_context(path, compiler)
    assert [x.item_id for x in replayed.selected] == [x.item_id for x in plan.selected]


def test_replay_refuses_tokenizer_mismatch(tmp_path):
    import pytest
    from lasr.tokenizers import CallableTokenizer

    items = [ContextItem("scope", "constraint", "scope", mandatory=True)]
    compiler = ContextCompiler()
    plan = compiler.compile(items, 100)
    path = write_context_replay(tmp_path / "replay.json", query="scope", items=items, plan=plan,
                                diversity_lambda=compiler.diversity_lambda)
    with pytest.raises(ValueError, match="tokenizer mismatch"):
        replay_context(path, ContextCompiler(tokenizer=CallableTokenizer("different", lambda text: len(text))))


def test_replay_refuses_selection_configuration_mismatch(tmp_path):
    import pytest

    items = [ContextItem("scope", "constraint", "scope", mandatory=True)]
    compiler = ContextCompiler(diversity_lambda=0.7)
    plan = compiler.compile(items, 100)
    path = write_context_replay(tmp_path / "replay.json", query="scope", items=items, plan=plan,
                                diversity_lambda=compiler.diversity_lambda)
    with pytest.raises(ValueError, match="diversity configuration"):
        replay_context(path, ContextCompiler(diversity_lambda=0.8))
