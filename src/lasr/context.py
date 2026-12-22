from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping

from .models import ContextItem, ContextPlan
from .tokenizers import CharacterHeuristicTokenizer, Tokenizer

_WORDS = re.compile(r"[a-z0-9_]+", re.IGNORECASE)


def _terms(text: str) -> set[str]:
    return set(_WORDS.findall(text.lower()))


def _similarity(left: ContextItem, right: ContextItem) -> float:
    a, b = _terms(left.summary or left.content), _terms(right.summary or right.content)
    return len(a & b) / len(a | b) if a and b else 0.0


class ContextCompiler:
    """Compile objective-specific context without mutating original evidence."""

    def __init__(self, diversity_lambda: float = 0.78, tokenizer: Tokenizer | None = None):
        if not 0.0 <= diversity_lambda <= 1.0:
            raise ValueError("diversity_lambda must be between 0 and 1")
        self.diversity_lambda = diversity_lambda
        self.tokenizer = tokenizer or CharacterHeuristicTokenizer()

    def _count(self, item: ContextItem) -> int:
        return self.tokenizer.count(item.render())

    @staticmethod
    def _base_score(item: ContextItem) -> float:
        values = (item.relevance, item.freshness, item.confidence)
        if any(not 0.0 <= value <= 1.0 for value in values):
            raise ValueError(f"scores must be between 0 and 1: {item.item_id}")
        return 0.50 * item.relevance + 0.25 * item.freshness + 0.25 * item.confidence

    def compile(self, items: Iterable[ContextItem], token_budget: int,
                retrieval_scores: Mapping[str, float] | None = None) -> ContextPlan:
        if token_budget < 1:
            raise ValueError("token_budget must be positive")
        materialized = list(items)
        by_id = {item.item_id: item for item in materialized}
        if len(by_id) != len(materialized):
            raise ValueError("context item IDs must be unique")
        if retrieval_scores:
            for item_id, score in retrieval_scores.items():
                if not math.isfinite(float(score)):
                    raise ValueError(f"retrieval score must be finite: {item_id}")
        if not by_id:
            return ContextPlan((), (), token_budget, 0, False,
                               tokenizer_name=self.tokenizer.name, tokenizer_exact=self.tokenizer.exact)
        warnings: list[str] = []
        for item in by_id.values():
            if item.stale:
                warnings.append(f"{item.item_id} is stale against the current source revision")
        selected: list[ContextItem] = []
        selected_ids: set[str] = set()
        stale_optional = {x.item_id for x in by_id.values() if x.stale and not x.mandatory}

        def closure(root: ContextItem, *, allow_stale: bool) -> tuple[list[ContextItem], list[str]] | None:
            pending, additions, visited, missing = [root], [], set(), []
            while pending:
                current = pending.pop()
                if current.item_id in visited or current.item_id in selected_ids:
                    continue
                if current.stale and not allow_stale:
                    return None
                visited.add(current.item_id)
                additions.append(current)
                for dep_id in current.depends_on:
                    dependency = by_id.get(dep_id)
                    if dependency is None:
                        missing.append(f"{current.item_id} references missing dependency {dep_id}")
                    else:
                        pending.append(dependency)
            return additions, missing

        mandatory = sorted((x for x in by_id.values() if x.mandatory), key=lambda x: x.item_id)
        for item in mandatory:
            result = closure(item, allow_stale=True)
            if result is None:
                continue
            additions, missing = result
            selected.extend(additions)
            selected_ids.update(x.item_id for x in additions)
            warnings.extend(missing)
            for current in additions:
                if current.stale:
                    warnings.append(f"mandatory dependency {current.item_id} is stale; retained for review")

        used = sum(self._count(x) for x in selected)
        if used > token_budget:
            warnings.append("mandatory context exceeds the token budget; retained rather than silently dropped")

        candidates = [x for x in by_id.values()
                      if x.item_id not in selected_ids and x.item_id not in stale_optional and not x.mandatory]
        remaining = token_budget - used
        while candidates and remaining > 0:
            best: ContextItem | None = None
            best_score = float("-inf")
            for candidate in candidates:
                result = closure(candidate, allow_stale=False)
                if result is None:
                    continue
                additions, missing = result
                if missing:
                    warnings.extend(missing)
                    continue
                incremental = [x for x in additions if x.item_id not in selected_ids]
                cost = sum(self._count(x) for x in incremental)
                if cost > remaining:
                    continue
                base = self._base_score(candidate)
                if retrieval_scores is not None:
                    retrieved = min(1.0, max(0.0, float(retrieval_scores.get(candidate.item_id, 0.0))))
                    base = 0.55 * base + 0.45 * retrieved
                redundancy = max((_similarity(candidate, chosen) for chosen in selected), default=0.0)
                mmr = (self.diversity_lambda * base
                       - (1.0 - self.diversity_lambda) * redundancy)
                # Only discount cost when the score is positive. Dividing a
                # negative score by cost pushes it toward zero, which made the
                # most redundant expensive item look best.
                score = mmr / max(1, cost) if mmr > 0 else mmr
                if score > best_score:
                    best, best_score = candidate, score
            if best is None:
                break
            result = closure(best, allow_stale=False)
            if result is None:
                candidates.remove(best)
                continue
            additions, _ = result
            for item in additions:
                if item.item_id not in selected_ids:
                    selected.append(item)
                    selected_ids.add(item.item_id)
                    remaining -= self._count(item)
            candidates = [x for x in candidates if x.item_id not in selected_ids]

        selected_ids = {x.item_id for x in selected}
        estimated = sum(self._count(x) for x in selected)
        return ContextPlan(tuple(selected), tuple(sorted(set(by_id) - selected_ids)), token_budget,
                           estimated, estimated > token_budget, tuple(dict.fromkeys(warnings)),
                           tokenizer_name=self.tokenizer.name, tokenizer_exact=self.tokenizer.exact)
