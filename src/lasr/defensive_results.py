"""Summarize already-graded defensive evaluation results without running tasks."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable, Mapping


_ALLOWED_FAMILIES = frozenset({"GHSA", "Defense"})
_OUTCOMES = frozenset({"passed", "failed", "error"})
_RESULT_FIELDS = frozenset({
    "case_id", "outcome", "input_tokens", "output_tokens",
    "cached_input_tokens",
})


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


def parse_defensive_results(
        payload: Any) -> tuple[str, tuple[str, ...], list[DefensiveCaseResult]]:
    """Parse an operator-supplied JSON defensive result payload.

    Expected fields are ``family`` (GHSA or Defense), ``planned`` (nonempty
    list of case IDs) and ``results`` (list of result objects). Unknown fields
    are rejected so misspelled token keys are not silently dropped.
    """
    if not isinstance(payload, Mapping):
        raise TypeError("defensive results payload must be a JSON object")
    unknown = set(payload) - {"family", "planned", "results"}
    if unknown:
        raise ValueError(
            "unexpected defensive results fields: "
            + ", ".join(sorted(str(key) for key in unknown)))
    missing = {"family", "planned", "results"} - set(payload)
    if missing:
        raise ValueError(
            "defensive results missing fields: "
            + ", ".join(sorted(missing)))
    family = payload["family"]
    if not isinstance(family, str) or family not in _ALLOWED_FAMILIES:
        raise ValueError("supported defensive families are GHSA and Defense")
    planned_raw = payload["planned"]
    if not isinstance(planned_raw, (list, tuple)):
        raise TypeError("planned must be a list of case IDs")
    planned = tuple(planned_raw)
    if not planned or any(
            not isinstance(item, str) or not item.strip()
            for item in planned):
        raise ValueError("planned case IDs must be nonempty strings")
    results_raw = payload["results"]
    if not isinstance(results_raw, (list, tuple)):
        raise ValueError("results must be a list")
    results: list[DefensiveCaseResult] = []
    for row in results_raw:
        if not isinstance(row, Mapping):
            raise ValueError("each defensive result must be an object")
        unknown_fields = set(row) - _RESULT_FIELDS
        if unknown_fields:
            raise ValueError(
                "unexpected defensive result fields: "
                + ", ".join(sorted(str(key) for key in unknown_fields)))
        for required in ("case_id", "outcome"):
            if required not in row:
                raise ValueError(f"defensive result missing {required}")
        results.append(DefensiveCaseResult(
            case_id=row["case_id"], outcome=row["outcome"],
            input_tokens=row.get("input_tokens"),
            output_tokens=row.get("output_tokens"),
            cached_input_tokens=row.get("cached_input_tokens")))
    return family, planned, results


def summarize_defensive_payload(payload: Any) -> dict[str, Any]:
    """Parse and summarize a defensive result payload as a JSON-ready dict."""
    family, planned, results = parse_defensive_results(payload)
    summary = summarize_defensive_results(family, planned, results)
    return asdict(summary)
