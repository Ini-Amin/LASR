from __future__ import annotations

from .models import Intent


class BudgetedScheduler:
    """Deterministic best-first intent queue; it does not execute tasks."""

    def __init__(self, max_total_cost: int):
        if max_total_cost < 0:
            raise ValueError("max_total_cost cannot be negative")
        self.max_total_cost = max_total_cost
        self.spent = 0
        self._queue: dict[str, Intent] = {}
        self._closed: set[str] = set()

    def enqueue(self, intent: Intent) -> bool:
        if intent.intent_id in self._queue or intent.intent_id in self._closed:
            return False
        if intent.estimated_cost < 0:
            raise ValueError("estimated_cost cannot be negative")
        self._queue[intent.intent_id] = intent
        return True

    def close(self, intent_id: str) -> None:
        self._queue.pop(intent_id, None)
        self._closed.add(intent_id)

    def next_intent(self) -> Intent | None:
        affordable = [i for i in self._queue.values() if self.spent + i.estimated_cost <= self.max_total_cost]
        if not affordable:
            return None
        chosen = max(affordable, key=lambda i: (i.priority, -i.created_order, i.intent_id))
        self._queue.pop(chosen.intent_id)
        self.spent += chosen.estimated_cost
        return chosen

    @property
    def remaining_budget(self) -> int:
        return max(0, self.max_total_cost - self.spent)

    @property
    def pending_count(self) -> int:
        return len(self._queue)
