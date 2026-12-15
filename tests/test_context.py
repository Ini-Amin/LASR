from lasr.context import ContextCompiler
from lasr.models import ContextItem


def test_mandatory_context_is_never_silently_dropped():
    items = [ContextItem("scope", "constraint", "scope must remain", mandatory=True),
             ContextItem("objective", "objective", "objective must remain", mandatory=True),
             ContextItem("optional", "history", "old unrelated note", relevance=0.1)]
    plan = ContextCompiler().compile(items, token_budget=2)
    ids = {x.item_id for x in plan.selected}
    assert {"scope", "objective"}.issubset(ids)
    assert plan.over_budget
    assert any("mandatory context exceeds" in w for w in plan.warnings)


def test_stale_optional_item_is_excluded():
    items = [ContextItem("scope", "constraint", "scope", mandatory=True),
             ContextItem("stale-proof", "evidence", "old proof", relevance=1.0,
                         source_revision="a", current_revision="b")]
    plan = ContextCompiler().compile(items, token_budget=500)
    assert "stale-proof" not in {x.item_id for x in plan.selected}
    assert "stale-proof" in plan.omitted_ids
    assert any("is stale" in w for w in plan.warnings)


def test_dependencies_are_included_with_selected_item():
    items = [ContextItem("scope", "constraint", "scope", mandatory=True),
             ContextItem("proof", "evidence", "source proof", relevance=0.9),
             ContextItem("finding", "finding", "candidate summary", relevance=1.0, depends_on=("proof",))]
    plan = ContextCompiler().compile(items, token_budget=500)
    ids = {x.item_id for x in plan.selected}
    assert {"finding", "proof"}.issubset(ids)


def test_mandatory_context_retains_stale_dependency_with_warning():
    items = [
        ContextItem("scope", "constraint", "scope anchor", mandatory=True, depends_on=("old-proof",)),
        ContextItem("old-proof", "evidence", "old source proof", source_revision="r1", current_revision="r2"),
    ]
    plan = ContextCompiler().compile(items, token_budget=500)
    selected = {x.item_id: x for x in plan.selected}
    assert "old-proof" in selected
    assert selected["old-proof"].stale
    assert "STALE" in plan.render()
    assert any("retained for review" in warning for warning in plan.warnings)


def test_optional_candidate_with_missing_dependency_is_skipped_with_warning():
    items = [ContextItem("scope", "constraint", "scope", mandatory=True),
             ContextItem("candidate", "finding", "candidate summary", relevance=1.0, depends_on=("missing",))]
    plan = ContextCompiler().compile(items, token_budget=500)
    assert "candidate" in plan.omitted_ids
    assert any("missing dependency" in warning for warning in plan.warnings)


def test_duplicate_context_ids_are_rejected():
    items = [ContextItem("same", "note", "first"), ContextItem("same", "note", "second")]
    try:
        ContextCompiler().compile(items, token_budget=100)
    except ValueError as exc:
        assert "unique" in str(exc)
    else:
        raise AssertionError("duplicate IDs should be rejected")
