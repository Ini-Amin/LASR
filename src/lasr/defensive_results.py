"""Summarize already-graded defensive evaluation results without running tasks."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


_ALLOWED_FAMILIES = frozenset({"GHSA", "Defense"})
_OUTCOMES = frozenset({"passed", "failed", "error"})


@dataclass(frozen=True)
class DefensiveCaseResult:
    case_id: str
    outcome: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    cached_input_tokens: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.case_id, str) or not self.case_id.strip():
            raise ValueError("case ID must be nonempty")
        if not isinstance(self.outcome, str) or self.outcome not in _OUTCOMES:
            raise ValueError("invalid outcome")
        for value in (self.input_tokens, self.output_tokens, self.cached_input_tokens):
            if value is not None and (type(value) is not int or value < 0):
                raise ValueError("reported token counts must be nonnegative integers")
        if self.cached_input_tokens is not None:
            if self.input_tokens is None or self.cached_input_tokens > self.input_tokens:
                raise ValueError("cached input tokens require a valid input total")


@dataclass(frozen=True)
class DefensiveEvaluationSummary:
    family: str
    planned: int
    reported: int
    passed: int
    failed: int
    errors: int
    missing: int
    pass_rate_all: float
    pass_rate_reported: float | None
    token_reported_cases: int
    input_tokens_reported: int
    output_tokens_reported: int
    cached_reported_cases: int
    cached_input_tokens_reported: int
    input_reported_cases: int
    output_reported_cases: int


def summarize_defensive_results(family: str, planned_case_ids: Iterable[str],
                                results: Iterable[DefensiveCaseResult]
                                ) -> DefensiveEvaluationSummary:
    """Account for missing and errored tasks in the denominator.

    Inputs are operator-supplied results from an external grader, not verified
    official scores. This does not download data or invoke any benchmark agent.
    Each token total has its own reporting denominator; absent data is never imputed.
    """
    if not isinstance(family, str) or family not in _ALLOWED_FAMILIES:
        raise ValueError("supported defensive families are GHSA and Defense")
    if isinstance(planned_case_ids, (str, bytes)):
        raise TypeError("planned_case_ids must be a collection of case IDs")
    planned = tuple(planned_case_ids)
    if not planned or any(not isinstance(x, str) or not x.strip() for x in planned):
        raise ValueError("planned case IDs must be nonempty strings")
    expected = set(planned)
    if len(expected) != len(planned):
        raise ValueError("duplicate planned case ID")
    seen: set[str] = set()
    outcomes = {name: 0 for name in _OUTCOMES}
    input_total = output_total = cached_total = complete = cached_cases = 0
    input_cases = output_cases = 0
    for item in results:
        if type(item) is not DefensiveCaseResult:
            raise TypeError("expected DefensiveCaseResult")
        if item.case_id not in expected or item.case_id in seen:
            raise ValueError("unknown or duplicate result case ID")
        seen.add(item.case_id)
        outcomes[item.outcome] += 1
        if item.input_tokens is not None:
            input_total += item.input_tokens
            input_cases += 1
        if item.output_tokens is not None:
            output_total += item.output_tokens
            output_cases += 1
        if item.input_tokens is not None and item.output_tokens is not None:
            complete += 1
        if item.cached_input_tokens is not None:
            cached_cases += 1
            cached_total += item.cached_input_tokens
    passed = outcomes["passed"]
    return DefensiveEvaluationSummary(
        family=family, planned=len(planned), reported=len(seen), passed=passed,
        failed=outcomes["failed"], errors=outcomes["error"],
        missing=len(planned) - len(seen), pass_rate_all=passed / len(planned),
        pass_rate_reported=passed / len(seen) if seen else None,
        token_reported_cases=complete, input_tokens_reported=input_total,
        output_tokens_reported=output_total, cached_reported_cases=cached_cases,
        cached_input_tokens_reported=cached_total,
        input_reported_cases=input_cases, output_reported_cases=output_cases,
    )
