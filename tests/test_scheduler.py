from lasr.models import Intent
from lasr.scheduler import BudgetedScheduler


def test_scheduler_uses_utility_per_cost_and_respects_budget():
    scheduler = BudgetedScheduler(max_total_cost=60)
    scheduler.enqueue(Intent("expensive", "g", "p1", "expensive", 1.0, 1.0, 50, 1))
    scheduler.enqueue(Intent("efficient", "g", "p2", "efficient", 0.8, 1.0, 10, 2))
    assert scheduler.next_intent().intent_id == "efficient"
    assert scheduler.remaining_budget == 50
    assert scheduler.next_intent().intent_id == "expensive"
    assert scheduler.next_intent() is None


def test_closed_intent_cannot_be_requeued():
    scheduler = BudgetedScheduler(max_total_cost=10)
    intent = Intent("i1", "g", "p", "task", 1.0, 1.0, 1, 1)
    scheduler.enqueue(intent)
    scheduler.close("i1")
    assert not scheduler.enqueue(intent)
