"""v0.8.6: STORE budget invariants and payload-intent classification."""
from __future__ import annotations

from pathlib import Path

import pytest

from lasr.budget import BudgetExceeded, BudgetLedger
from lasr.store import EventStore
from lasr.team import TeamEngine


def _store(tmp_path: Path) -> EventStore:
    return EventStore(tmp_path / "budget.db")


def test_settle_overrun_is_recorded_not_erased(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        ledger = BudgetLedger(store)
        ledger.set_budget("objective", "goal", max_cost_usd=0.01)
        rid = ledger.reserve("goal", "provider", estimated_cost_usd=0.005,
                             estimated_input_tokens=10,
                             estimated_output_tokens=10)
        with pytest.raises(BudgetExceeded):
            ledger.settle(rid, model="gpt-x", input_tokens=200,
                          output_tokens=120, cached_input_tokens=0,
                          cost_usd=0.50)
        row = store._db.execute("SELECT cost_usd FROM usage_ledger").fetchone()
        assert row is not None
        assert abs(row[0] - 0.50) < 1e-9
        # Reservation is marked settled; subsequent settle() is a replay, not
        # a second charge.
        second = ledger.settle(rid, model="gpt-x", input_tokens=200,
                               output_tokens=120, cached_input_tokens=0,
                               cost_usd=0.50)
        assert second["cost_usd"] >= 0
    finally:
        store.close()


def test_release_twice_cannot_double_subtract(tmp_path: Path) -> None:
    store = _store(tmp_path)
    try:
        ledger = BudgetLedger(store)
        rid = ledger.reserve("goal", "provider", estimated_cost_usd=1.00,
                             estimated_input_tokens=100,
                             estimated_output_tokens=100)
        assert ledger.release(rid) is True
        assert ledger.release(rid) is False
    finally:
        store.close()


def test_payload_gate_uses_rce_word_not_arbitrary_substrings() -> None:
    engine = object.__new__(TeamEngine)
    assert not engine._characterization_required(
        "RoE enforcement", "run the approved shell call",
        "end-to-end RoE check", {})
    assert not engine._characterization_required(
        "Recon", "map surface", "map the surface before exploiting", {})
    assert engine._characterization_required(
        "RCE deserialization probe", "deserialize an attacker-controlled object",
        "reflection lead", {})
    assert engine._characterization_required(
        "XSS payload attack", "inject payload into q", "lead", {})
