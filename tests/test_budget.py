from concurrent.futures import ThreadPoolExecutor
import json

import pytest

from lasr.budget import BudgetExceeded, BudgetLedger, ReservationError
from lasr.store import EventStore


def test_usage_ledger_preserves_raw_metadata_until_finalization(tmp_path):
    store = EventStore(tmp_path / "usage.db")
    ledger = BudgetLedger(store)
    row = ledger.record("objective-1", "provider-a", "model-x",
                        input_tokens=100, output_tokens=20, cached_input_tokens=30,
                        cost_usd=0.025, metadata={"region": "local", "token_count": 17})
    assert row["input_tokens"] == 100
    assert row["cached_input_tokens"] == 30
    assert json.loads(row["metadata_json"]) == {"region": "local", "token_count": 17}
    summary = ledger.summary(objective_id="objective-1")
    assert summary["calls"] == 1
    assert summary["cost_usd"] == 0.025
    assert summary["confirmed_findings"] == 0
    assert summary["cost_per_confirmed_finding_usd"] is None
    store.append("hunt.finding", {"run_id": "objective-1", "status": "confirmed"})
    store.append("hunt.finding", {"run_id": "objective-1", "status": "confirmed"})
    store.append("hunt.finding", {"run_id": "objective-1", "status": "held"})
    store.append("hunt.finding", {"run_id": "other", "status": "confirmed"})
    summary = ledger.summary(objective_id="objective-1")
    assert summary["confirmed_findings"] == 2
    assert summary["held_findings"] == 1
    assert summary["cost_per_confirmed_finding_usd"] == 0.0125
    store.close()


def test_budget_reservations_enforce_objective_and_provider_limits(tmp_path):
    store = EventStore(tmp_path / "budget.db")
    ledger = BudgetLedger(store)
    ledger.set_budget("objective", "obj", max_cost_usd=0.5, max_input_tokens=1000)
    ledger.set_budget("provider", "p", max_cost_usd=0.4)
    reservation = ledger.reserve("obj", "p", estimated_cost_usd=0.3,
                                 estimated_input_tokens=500, estimated_output_tokens=100)
    with pytest.raises(BudgetExceeded):
        ledger.reserve("obj", "p", estimated_cost_usd=0.2,
                       estimated_input_tokens=100, estimated_output_tokens=10)
    ledger.settle(reservation, model="m", input_tokens=400, output_tokens=50, cost_usd=0.25)
    assert ledger.summary(provider="p")["calls"] == 1
    store.close()


def test_concurrent_reservations_cannot_overspend_budget(tmp_path):
    path = tmp_path / "concurrent.db"
    setup = EventStore(path)
    BudgetLedger(setup).set_budget("objective", "obj", max_cost_usd=1.0)
    setup.close()
    stores = [EventStore(path) for _ in range(8)]

    def reserve_one(index):
        store = stores[index % len(stores)]
        try:
            return BudgetLedger(store).reserve(
                "obj", "provider", estimated_cost_usd=0.2,
                estimated_input_tokens=1, estimated_output_tokens=1,
                idempotency_key=f"reserve-{index}")
        except BudgetExceeded:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(reserve_one, range(10)))
    assert sum(result is not None for result in results) == 5
    for store in stores:
        store.close()


def test_released_or_expired_reservation_key_cannot_be_reused(tmp_path):
    store = EventStore(tmp_path / "reservation-retry.db")
    ledger = BudgetLedger(store)
    reservation = ledger.reserve("obj", "provider", estimated_cost_usd=0.1,
                                 estimated_input_tokens=1, estimated_output_tokens=1,
                                 idempotency_key="one-shot")
    assert ledger.release(reservation)
    with pytest.raises(ReservationError, match="released"):
        ledger.reserve("obj", "provider", estimated_cost_usd=0.1,
                       estimated_input_tokens=1, estimated_output_tokens=1,
                       idempotency_key="one-shot")
    store.close()
