import json
import shutil
import subprocess
from dataclasses import asdict
from pathlib import Path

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


ROOT = Path(__file__).resolve().parents[1]
READER_HTML = ROOT / "ui" / "report-reader.html"
REVIEW_UI_HTML = ROOT / "tools" / "lasr-review" / "ui" / "index.html"


def _validation_block(path):
    text = path.read_text(encoding="utf-8")
    start = "/* report validation:start */"
    end = "/* report validation:end */"
    assert start in text and end in text
    return text.split(start, 1)[1].split(end, 1)[0].strip()


def test_standalone_reader_and_review_ui_share_finalized_report_rules():
    reader = _validation_block(READER_HTML)
    review_ui = _validation_block(REVIEW_UI_HTML)
    assert reader == review_ui
    assert "MAX_JSON_DEPTH=66" in reader
    assert "MAX_FINALIZED_AT=80" in reader
    assert 'v.finalized_at.length>0&&v.finalized_at.length<MAX_FINALIZED_AT' in reader


@pytest.mark.skipif(shutil.which("node") is None, reason="node is required for the UI validation test")
def test_ui_validation_matches_strict_report_rules():
    block = _validation_block(READER_HTML)
    report = asdict(finalize_report_draft({"summary": "Local review"}))
    valid = json.dumps(report)
    def case(changes):
        return json.dumps({**report, **changes})

    dup_top = valid.replace(
        '"artifact_type": "report_draft",',
        '"artifact_type": "report_draft", "artifact_type": "report_draft",',
        1,
    )
    dup_nested = valid.replace(
        '"summary": "Local review"',
        '"summary": "Local review", "summary": "duplicate"',
        1,
    )
    def nested(n):
        return "[" * n + "]" * n

    def report_with_nested(n):
        return valid.replace(
            '"summary": "Local review"',
            '"nested": ' + nested(n),
            1,
        )
    long_stamp = case({"finalized_at": "x" * 79})
    cases = [
        (valid, True, None),
        (case({"content": {"html": "a{b}:c", "C:1": "A\"B", "k": "[[{"}}), True, None),
        (case({"artifact_type": "completed_task"}), True, None),
        (long_stamp, True, None),
        (case({"finalized_at": ""}), False, None),
        (case({"finalized_at": "x" * 80}), False, None),
        (case({"finalized_at": "x" * 200000}), False, None),
        (case({"artifact_type": "unknown"}), False, None),
        (case({"output_sha256": "A" * 64}), False, None),
        (case({"source_sha256": "a" * 63}), False, None),
        (case({"redactions_applied": -1}), False, None),
        (case({"redactions_applied": True}), False, None),
        (case({"redactions_applied": 1.5}), False, None),
        (case({"extra": "not part of the envelope"}), False, None),
        (json.dumps({k: v for k, v in report.items() if k != "content"}), False, None),
        (dup_top, False, "Duplicate JSON key."),
        (dup_nested, False, "Duplicate JSON key."),
        (report_with_nested(64), True, None),
        (report_with_nested(65), False, "Too many nested levels."),
        ("not JSON", False, "Unable to read this JSON file."),
    ]
    script = """
const data = JSON.parse(require("fs").readFileSync(0, "utf8"));
const api = new Function(data.block + "\\nreturn {strictJson, validFinalizedReport};")();
const out = data.cases.map(([text]) => {
  try {
    const value = api.strictJson(text);
    return {ok: true, valid: api.validFinalizedReport(value)};
  } catch (error) {
    return {ok: false, error: error.message};
  }
});
process.stdout.write(JSON.stringify(out));
"""
    payload = json.dumps({"block": block, "cases": [(text,) for text, _, _ in cases]})
    completed = subprocess.run(
        ["node", "-e", script], input=payload, text=True, capture_output=True, check=True
    )
    results = json.loads(completed.stdout)
    for (text, expected_valid, expected_error), result in zip(cases, results):
        if expected_error is not None:
            assert result == {"ok": False, "error": expected_error}, text[:80]
        else:
            assert result == {"ok": True, "valid": expected_valid}, text[:80]
