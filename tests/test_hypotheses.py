from __future__ import annotations

import pytest

from lasr.hypotheses import (Hypothesis, HypothesisError, HypothesisLedger,
                             portfolio_gaps)
from lasr.store import EventStore


def test_ledger_add_update_and_reload(tmp_path):
    store = EventStore(tmp_path / "events.db")
    ledger = HypothesisLedger(store, "run-1")
    hyp = ledger.add(
        "BOLA on /api/users/{id} lets any user read others' profiles",
        disprove_if="GET /api/users/2 with user A session returns 403 for all ids",
        predictions=["user A receives HTTP 200 with user B email"],
        confidence=0.6,
    )
    assert hyp.id.startswith("h-")
    assert hyp.status == "open"
    assert hyp.confidence == 0.6
    updated = ledger.update(
        hyp.id,
        status="supported",
        confidence=0.9,
        add_evidence=["fact-123"],
        add_intent=["i-abc"],
        verdict_reason="Differential response showed user B data",
    )
    assert updated.status == "supported"
    assert updated.evidence == ["fact-123"]
    assert updated.intent_ids == ["i-abc"]
    assert updated.verdict_reason.startswith("Differential")
    assert store.events_by_type("hunt.hypothesis_created")
    assert store.events_by_type("hunt.hypothesis_updated")

    reloaded = HypothesisLedger.load(store, "run-1")
    assert [h.to_dict() for h in reloaded.list()] == [updated.to_dict()]
    store.close()


def test_ledger_validates_fields_and_updates(tmp_path):
    store = EventStore(tmp_path / "events.db")
    ledger = HypothesisLedger(store, "run-1")
    with pytest.raises(HypothesisError):
        ledger.add("", "disprove if 403")
    with pytest.raises(HypothesisError):
        ledger.add("statement", "")
    with pytest.raises(HypothesisError):
        ledger.add("statement", "disprove", confidence=1.5)
    first = ledger.add("statement", "disprove")
    with pytest.raises(HypothesisError):
        ledger.add("  statement  ", "other disprove")
    with pytest.raises(HypothesisError):
        ledger.update("h-missing", status="refuted")
    with pytest.raises(HypothesisError):
        ledger.update(first.id, status="maybe")
    refuted = ledger.update(first.id, status="refuted", add_evidence="fact-1")
    assert refuted.evidence == ["fact-1"]
    assert ledger.counts()["refuted"] == 1
    store.close()


def test_ledger_ignores_other_runs_and_compacts_snapshot(tmp_path):
    store = EventStore(tmp_path / "events.db")
    one = HypothesisLedger(store, "run-1")
    two = HypothesisLedger(store, "run-2")
    one.add("first hypothesis", "first disprove")
    two.add("second hypothesis", "second disprove")
    assert [h.statement for h in one.list()] == ["first hypothesis"]
    snap = one.snapshot()
    assert snap[0]["statement"] == "first hypothesis"
    assert snap[0]["status"] == "open"
    store.close()


def test_portfolio_gaps_flags_open_untested_and_stale_hypotheses(tmp_path):
    store = EventStore(tmp_path / "events.db")
    ledger = HypothesisLedger(store, "run-1")
    untested = ledger.add("untested", "disprove one")
    running = ledger.add("running", "disprove two")
    ledger.update(running.id, add_intent=["i-running"])
    finished = ledger.add("finished", "disprove three")
    ledger.update(finished.id, add_intent=["i-done"])
    done = ledger.add("refuted hyp", "disprove four", confidence=0.2)
    ledger.update(done.id, status="refuted")

    gaps = portfolio_gaps(
        ledger.list(), intent_states={"i-running": "running", "i-done": "done"})
    assert [h.id for h in gaps] == [untested.id, finished.id]
    assert all(isinstance(h, Hypothesis) for h in gaps)
    store.close()


def test_team_planner_tools_register_link_and_update_hypotheses(tmp_path):
    import json
    from lasr.engine import HuntConfig
    from lasr.llm import ScriptedProvider
    from lasr.team import TeamEngine

    store = EventStore(tmp_path / "events.db")
    config = HuntConfig(goal="find bola", workspace=tmp_path / "ws",
                        mode="team", target="http://127.0.0.1:9")
    engine = TeamEngine(
        ScriptedProvider(responses=[], model="planner"),
        ScriptedProvider(responses=[], model="worker"),
        store, config)
    created = engine._planner_tool("add_hypothesis", {
        "statement": "BOLA lets user A read user B profile",
        "disprove_if": "cross-user GET always returns 403",
        "predictions": ["cross-user GET returns 200 with user B email"],
        "confidence": 0.7,
    }, None)
    assert created["recorded"] is True
    hyp_id = created["hypothesis_id"]

    queued = engine._planner_tool("add_intent", {
        "title": "Cross-user profile probe",
        "instruction": "GET /api/users/2 as user A and compare",
        "reason": "discriminates BOLA hypothesis",
        "hypothesis_id": hyp_id,
    }, None)
    assert queued["recorded"] is True
    intent_id = queued["intent_id"]
    assert engine.hypotheses.get(hyp_id).intent_ids == [intent_id]
    assert engine.intents[0].hypothesis_id == hyp_id

    unknown = engine._planner_tool("add_intent", {
        "title": "Unknown hypothesis probe",
        "instruction": "GET /api/other",
        "reason": "tests unknown id",
        "hypothesis_id": "h-missing",
    }, None)
    assert unknown["recorded"] is False
    assert unknown["reason_code"] == "unknown_hypothesis"

    updated = engine._planner_tool("update_hypothesis", {
        "hypothesis_id": hyp_id,
        "status": "supported",
        "confidence": 0.92,
        "evidence": ["fact-1"],
        "verdict_reason": "Cross-user response leaked email",
    }, None)
    assert updated["recorded"] is True
    assert updated["status"] == "supported"

    snapshot = json.loads(engine._state_snapshot())
    assert snapshot["hypotheses"]["counts"]["supported"] == 1
    assert snapshot["intents"][0]["hypothesis_id"] == hyp_id

    gap_hyp = engine._planner_tool("add_hypothesis", {
        "statement": "IDOR on invoices",
        "disprove_if": "invoice 2 returns 403 for user A",
        "confidence": 0.8,
    }, None)["hypothesis_id"]
    snapshot = json.loads(engine._state_snapshot())
    assert [item["id"] for item in snapshot["hypotheses"]["needs_test"]] == [
        gap_hyp]
    bad = engine._planner_tool("update_hypothesis", {
        "hypothesis_id": gap_hyp, "intent_ids": ["i-missing"]}, None)
    assert bad["recorded"] is False and bad["error"] == "unknown_intent"
    store.close()
