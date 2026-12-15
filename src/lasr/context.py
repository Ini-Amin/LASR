from __future__ import annotations

import re
from collections.abc import Iterable

from .models import ContextItem, ContextPlan

_WORDS = re.compile(r"[a-z0-9_]+", re.IGNORECASE)


def _terms(text: str) -> set[str]:
    return set(_WORDS.findall(text.lower()))


def _similarity(left: ContextItem, right: ContextItem) -> float:
    a, b = _terms(left.summary or left.content), _terms(right.summary or right.content)
    return len(a & b) / len(a | b) if a and b else 0.0


class ContextCompiler:
    """Deterministic context selection; source evidence is never mutated."""

    def __init__(self, diversity_lambda: float = 0.78):
        if not 0.0 <= diversity_lambda <= 1.0:
            raise ValueError("diversity_lambda must be between 0 and 1")
        self.diversity_lambda = diversity_lambda

    @staticmethod
    def _base_score(item: ContextItem) -> float:
        values = (item.relevance, item.freshness, item.confidence)
        if any(not 0.0 <= value <= 1.0 for value in values):
            raise ValueError(f"scores must be between 0 and 1: {item.item_id}")
        return 0.50 * item.relevance + 0.25 * item.freshness + 0.25 * item.confidence

    def compile(self, items: Iterable[ContextItem], token_budget: int) -> ContextPlan:
        if token_budget < 1:
            raise ValueError("token_budget must be positive")
        materialized = list(items)
        by_id = {item.item_id: item for item in materialized}
        if len(by_id) != len(materialized):
            raise ValueError("context item IDs must be unique")
        if not by_id:
            return ContextPlan((), (), token_budget, 0, False)
        warnings = []
        mandatory = [x for x in by_id.values() if x.mandatory]
        stale_optional = {x.item_id for x in by_id.values() if x.stale and not x.mandatory}
        for item in by_id.values():
            if item.stale:
                warnings.append(f"{item.item_id} is stale against the current source revision")
        selected, selected_ids = [], set()

        def add_with_dependencies(item, destination, ids):
            pending, additions, visited = [item], [], set()
            while pending:
                current = pending.pop()
                if current.item_id in ids or current.item_id in visited:
                    continue
                if current.item_id in stale_optional:
                    return False
                visited.add(current.item_id)
                additions.append(current)
                for dep_id in current.depends_on:
                    dep = by_id.get(dep_id)
                    if dep is None:
                        warnings.append(f"{current.item_id} references missing dependency {dep_id}")
                        return False
                    pending.append(dep)
            destination.extend(additions)
            ids.update(visited)
            return True

        for item in sorted(mandatory, key=lambda x: x.item_id):
            if not add_with_dependencies(item, selected, selected_ids):
                warnings.append(f"mandatory item {item.item_id} has an unavailable dependency")
                selected.append(item)
                selected_ids.add(item.item_id)
        used = sum(x.token_estimate for x in selected)
        if used > token_budget:
            warnings.append("mandatory context exceeds the token budget; retained rather than silently dropped")
        candidates = [x for x in by_id.values() if x.item_id not in selected_ids and x.item_id not in stale_optional and not x.mandatory]
        remaining = token_budget - used
        while candidates and remaining > 0:
            best, best_score = None, float("-inf")
            for candidate in candidates:
                trial, trial_ids = [], set()
                if not add_with_dependencies(candidate, trial, trial_ids):
                    continue
                incremental = [x for x in trial if x.item_id not in selected_ids]
                cost = sum(x.token_estimate for x in incremental)
                if cost > remaining:
                    continue
                redundancy = max((_similarity(candidate, chosen) for chosen in selected), default=0.0)
                score = (self.diversity_lambda * self._base_score(candidate) - (1 - self.diversity_lambda) * redundancy) / max(1, cost)
                if score > best_score:
                    best, best_score = candidate, score
            if best is None:
                break
            before = set(selected_ids)
            add_with_dependencies(best, selected, selected_ids)
            remaining -= sum(x.token_estimate for x in selected if x.item_id not in before)
            candidates = [x for x in candidates if x.item_id not in selected_ids]
        ids = {x.item_id for x in selected}
        estimated = sum(x.token_estimate for x in selected)
        return ContextPlan(tuple(selected), tuple(sorted(set(by_id) - ids)), token_budget, estimated,
                           estimated > token_budget, tuple(dict.fromkeys(warnings)))
