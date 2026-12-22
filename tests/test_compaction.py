import pytest

from lasr.compaction import ExtractiveCompactor
from lasr.context import ContextCompiler
from lasr.models import ContextItem


def test_compactor_keeps_provenance_without_expanding_full_source():
    source = [ContextItem("finding-1", "finding", "A long finding description. " * 20, relevance=0.9),
              ContextItem("note-2", "note", "A related historical note. " * 20, relevance=0.6)]
    digest = ExtractiveCompactor().compact(source, digest_id="digest-1", max_chars=220)
    assert digest.trust == "derived_digest"
    assert digest.provenance_refs
    plan = ContextCompiler().compile([digest], token_budget=200)
    assert [x.item_id for x in plan.selected] == ["digest-1"]
    assert "finding-1" not in [x.item_id for x in plan.selected]
    assert "finding-1" in plan.render()


def test_compactor_survives_minimum_char_budgets():
    source = [ContextItem("finding-1", "finding", "finding detail " * 20)]
    for max_chars in (80, 85, 90, 95):
        digest = ExtractiveCompactor().compact(
            source, digest_id=f"digest-{max_chars}", max_chars=max_chars)
        assert len(digest.content) <= max_chars
        assert "finding-1" in digest.provenance_refs


def test_compactor_refuses_mandatory_context():
    with pytest.raises(ValueError, match="mandatory context"):
        ExtractiveCompactor().compact([ContextItem("scope", "scope", "approved scope", mandatory=True)],
                                      digest_id="bad-digest")


def test_compactor_refuses_stale_source():
    stale = ContextItem("old-proof", "evidence", "old revision proof",
                        source_revision="a", current_revision="b")
    with pytest.raises(ValueError, match="stale items"):
        ExtractiveCompactor().compact([stale], digest_id="stale-digest")
