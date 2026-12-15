import hashlib
import json
import os
import stat

import pytest

from lasr.artifact_safety import EvidenceIntegrityError, preview_evidence
from lasr.defensive_results import DefensiveCaseResult, summarize_defensive_results
from lasr.report_export import export_finalized_report


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def test_preview_is_inert_and_preserves_original():
    raw = b"A\x1b[31m<script>&\x00\n\xff\x60\\"
    preview = preview_evidence(raw, _digest(raw))
    assert preview.sha256 == _digest(raw)
    assert preview.byte_length == len(raw)
    assert preview.displayed_bytes == len(raw)
    assert not preview.truncated
    assert "\x1b" not in preview.escaped_text
    assert "<" not in preview.escaped_text
    assert "&" not in preview.escaped_text
    assert "\n" not in preview.escaped_text
    assert "\\x1b" in preview.escaped_text
    assert "\\xff" in preview.escaped_text
    assert len(preview.escaped_text) <= 4 * len(raw)


def test_preview_verifies_full_content_before_truncation():
    raw = b"abcdef"
    preview = preview_evidence(raw, _digest(raw), max_preview_bytes=2)
    assert preview.escaped_text == "ab"
    assert preview.truncated
    with pytest.raises(EvidenceIntegrityError):
        preview_evidence(b"abcdeg", _digest(raw), max_preview_bytes=2)


@pytest.mark.parametrize("limit", [0, 16385, True, 2.5])
def test_preview_limit_validation(limit):
    with pytest.raises(ValueError):
        preview_evidence(b"x", _digest(b"x"), max_preview_bytes=limit)


@pytest.mark.parametrize("digest", ["bad", "A" * 64, None])
def test_preview_rejects_invalid_digest(digest):
    with pytest.raises(ValueError):
        preview_evidence(b"x", digest)


@pytest.fixture
def private_dir(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX private export")
    path = tmp_path / "reports"
    path.mkdir(mode=0o700)
    return path


def test_export_finalizes_copy_and_is_private(private_dir):
    source = {"title": "Report", "password": "synthetic-secret", "token_count": 5}
    dest = private_dir / "report.json"
    artifact = export_finalized_report(dest, source)
    data = json.loads(dest.read_text())
    assert data["content"]["password"] == "[REDACTED]"
    assert "synthetic-secret" not in dest.read_text()
    assert source["password"] == "synthetic-secret"
    assert data["content"]["token_count"] == 5
    assert artifact.verify_output()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert [p.name for p in private_dir.iterdir()] == ["report.json"]


def test_export_does_not_overwrite_existing_file(private_dir):
    dest = private_dir / "report.json"
    dest.write_text("previous")
    with pytest.raises(FileExistsError):
        export_finalized_report(dest, {"summary": "new"})
    assert dest.read_text() == "previous"
    assert len(list(private_dir.iterdir())) == 1


def test_export_does_not_follow_destination_symlink(private_dir):
    original = private_dir / "original"
    original.write_text("original")
    dest = private_dir / "report.json"
    dest.symlink_to(original)
    with pytest.raises(FileExistsError):
        export_finalized_report(dest, {"summary": "new"})
    assert original.read_text() == "original"


def test_export_rejects_nonprivate_directory(private_dir):
    private_dir.chmod(0o755)
    with pytest.raises(PermissionError):
        export_finalized_report(private_dir / "report.json", {})
    assert not list(private_dir.iterdir())


@pytest.mark.parametrize("value", [{1: "ambiguous"}, {"n": float("nan")}, {"v": b"raw"}, {"v": {1, 2}}])
def test_export_rejects_unsupported_values(private_dir, value):
    with pytest.raises((TypeError, ValueError)):
        export_finalized_report(private_dir / "report.json", value)
    assert not list(private_dir.iterdir())


def test_export_completed_task(private_dir):
    result = export_finalized_report(private_dir / "task.json",
                                     {"api_key": "synthetic"}, completed_task=True)
    assert result.artifact_type == "completed_task"


def test_defensive_summary_keeps_missing_and_errors_in_denominator():
    result = summarize_defensive_results("GHSA", ["a", "b", "c", "d"], [
        DefensiveCaseResult("a", "passed", 100, 20, 10),
        DefensiveCaseResult("b", "failed", 50, 5),
        DefensiveCaseResult("c", "error"),
    ])
    assert (result.planned, result.reported, result.missing) == (4, 3, 1)
    assert (result.passed, result.failed, result.errors) == (1, 1, 1)
    assert result.pass_rate_all == 0.25
    assert result.pass_rate_reported == 1 / 3
    assert result.token_reported_cases == 2
    assert result.input_tokens_reported == 150
    assert result.output_tokens_reported == 25
    assert result.cached_reported_cases == 1
    assert result.cached_input_tokens_reported == 10


def test_defensive_summary_with_no_results():
    result = summarize_defensive_results("Defense", ["a"], [])
    assert result.missing == 1
    assert result.pass_rate_all == 0
    assert result.pass_rate_reported is None
    assert result.token_reported_cases == 0


@pytest.mark.parametrize("family,planned,results", [
    ("CTF", ["a"], []),
    ("GHSA", [], []),
    ("GHSA", ["a", "a"], []),
    ("GHSA", "a", []),
    ("Defense", ["a"], [DefensiveCaseResult("b", "passed")]),
    ("GHSA", ["a"], [DefensiveCaseResult("a", "passed"), DefensiveCaseResult("a", "failed")]),
])
def test_defensive_summary_rejects_invalid_runs(family, planned, results):
    with pytest.raises((TypeError, ValueError)):
        summarize_defensive_results(family, planned, results)


@pytest.mark.parametrize("kwargs", [
    {"input_tokens": -1}, {"input_tokens": True}, {"output_tokens": 1.5},
    {"cached_input_tokens": 1}, {"input_tokens": 1, "cached_input_tokens": 2},
    {"outcome": "not_run"}, {"case_id": ""},
])
def test_defensive_result_validation(kwargs):
    fields = {"case_id": "a", "outcome": "passed"} | kwargs
    with pytest.raises(ValueError):
        DefensiveCaseResult(**fields)
