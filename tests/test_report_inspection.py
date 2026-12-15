import json
from dataclasses import asdict

import pytest

from lasr.redaction import finalize_report_draft
from lasr.report_inspection import inspect_finalized_report, MAX_REPORT_BYTES
from lasr.defensive_results import DefensiveCaseResult, summarize_defensive_results


def _report(**changes):
    value = asdict(finalize_report_draft({"summary": "Local review"}))
    value.update(changes)
    return json.dumps(value).encode()


def test_inspect_report_matches_output_digest():
    inspection = inspect_finalized_report(_report())
    assert inspection.output_digest_matches
    assert inspection.artifact.content == {"summary": "Local review"}


def test_inspect_report_detects_modified_output():
    assert not inspect_finalized_report(_report(content={"summary": "Changed"})).output_digest_matches


def test_inspect_report_does_not_certify_source_digest():
    inspection = inspect_finalized_report(_report(source_sha256="0" * 64))
    assert inspection.output_digest_matches
    assert inspection.artifact.source_sha256 == "0" * 64


@pytest.mark.parametrize("changes", [
    {"artifact_type": "unknown"},
    {"output_sha256": "bad"},
    {"redactions_applied": True},
    {"redactions_applied": -1},
    {"finalized_at": "2026-12-15T00:00:00"},
    {"extra": "not part of the envelope"},
    {"content": {"amount": float("inf")}},
])
def test_inspect_rejects_malformed_reports(changes):
    with pytest.raises(ValueError):
        inspect_finalized_report(_report(**changes))


def test_inspect_rejects_duplicate_fields_and_invalid_encoding():
    with pytest.raises(ValueError):
        inspect_finalized_report(b'{"content":1,"content":2}')
    with pytest.raises(ValueError):
        inspect_finalized_report(b"\xff")


def test_inspect_rejects_large_report():
    with pytest.raises(ValueError, match="limit"):
        inspect_finalized_report(b"x" * (MAX_REPORT_BYTES + 1))


def test_partial_token_measurements_have_independent_denominators():
    s = summarize_defensive_results("Defense", ["a", "b", "c", "d"], [
        DefensiveCaseResult("a", "passed", input_tokens=100, cached_input_tokens=5),
        DefensiveCaseResult("b", "failed", output_tokens=20),
        DefensiveCaseResult("c", "error", input_tokens=10, output_tokens=2),
    ])
    assert s.input_tokens_reported == 110
    assert s.output_tokens_reported == 22
    assert s.input_reported_cases == 2
    assert s.output_reported_cases == 2
    assert s.token_reported_cases == 1
    assert s.cached_reported_cases == 1
    assert s.missing == 1
    assert s.pass_rate_all == 0.25


def test_zero_token_measurements_are_counted_not_imputed():
    s = summarize_defensive_results("GHSA", ["a", "b"], [
        DefensiveCaseResult("a", "passed", input_tokens=0, output_tokens=0),
        DefensiveCaseResult("b", "error"),
    ])
    assert s.input_reported_cases == s.output_reported_cases == 1
    assert s.input_tokens_reported == s.output_tokens_reported == 0
