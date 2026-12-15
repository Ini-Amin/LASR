import hashlib
import json

import pytest

from lasr.release_gate import PHASES, validate


def _write(root, relative, content):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _status(root, shipped=5, unchecked=False, readme_shipped=None):
    headings, rows = [], []
    for i, phase in enumerate(PHASES):
        status = "SHIPPED" if i < shipped else "PLANNED"
        row_status = "SHIPPED" if i < (shipped if readme_shipped is None else readme_shipped) else "PLANNED"
        headings.append(f"## {phase} — Phase title · {status}\n\n- [{' ' if unchecked and i == 5 else 'x'}] Acceptance criterion\n")
        rows.append(f"| {phase} — Phase title | **{row_status}** | Focus |")
    _write(root, "docs/roadmap.md", "\n".join(headings))
    _write(root, "README.md", "\n".join(rows))


def _record(root, phase="P5", **overrides):
    review = _write(root, f"docs/reviews/{phase.lower()}-implementation.md", "Review evidence\n")
    bench = _write(root, f"docs/benchmarks/{phase.lower()}-results.md", "Benchmark evidence\n")
    def evidence(path):
        return {"path": path.relative_to(root).as_posix(), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    record = {
        "schema_version": 1,
        "phase": phase,
        "stage": "implementation",
        "verdict": "pass",
        "reviewer": "fixture-reviewer",
        "review_mode": "in_session",
        "implementation_revision": "a" * 40,
        "ci_run_url": "https://github.com/Ini-Amin/LASR/actions/runs/123",
        "ci_conclusion": "success",
        "review_document": evidence(review),
        "benchmark_document": evidence(bench),
        "limitations": ["Synthetic fixture only"],
        "findings": [{"id": "D1", "severity": "high", "status": "resolved", "resolution": "Regression test"}],
    }
    record.update(overrides)
    return _write(root, f"docs/reviews/{phase.lower()}-release.json", json.dumps(record))


def test_planned_phases_do_not_require_release_records(tmp_path):
    _status(tmp_path)
    assert validate(tmp_path) == []


def test_consistent_implementation_release_record(tmp_path):
    _status(tmp_path, shipped=6)
    _record(tmp_path)
    assert validate(tmp_path) == []


def test_missing_release_record_fails(tmp_path):
    _status(tmp_path, shipped=6)
    assert any("P5: release evidence rejected" in x for x in validate(tmp_path))


def test_readme_mismatch_fails(tmp_path):
    _status(tmp_path, shipped=5, readme_shipped=6)
    assert any("status mismatch" in x for x in validate(tmp_path))


def test_unchecked_acceptance_fails(tmp_path):
    _status(tmp_path, shipped=6, unchecked=True)
    _record(tmp_path)
    assert any("unchecked acceptance" in x for x in validate(tmp_path))


@pytest.mark.parametrize("overrides,message", [
    ({"stage": "design"}, "implementation review"),
    ({"verdict": "conditional"}, "implementation review"),
    ({"ci_conclusion": "failure"}, "successful CI"),
    ({"review_mode": "unknown"}, "review mode"),
    ({"implementation_revision": "short"}, "full implementation commit"),
    ({"findings": [{"id": "D1", "severity": "critical", "status": "open"}]}, "unresolved critical/high"),
    ({"findings": [{"id": "D1", "severity": "high", "status": "accepted", "resolution": "waived"}]}, "unresolved critical/high"),
    ({"findings": [{"id": "D1", "severity": "medium", "status": "resolved"}]}, "rationale missing"),
    ({"review_document": {"path": "docs/reviews/../../outside.md", "sha256": "a" * 64}}, "invalid relative evidence path"),
])
def test_release_record_rejects_invalid_claims(tmp_path, overrides, message):
    _status(tmp_path, shipped=6)
    _record(tmp_path, **overrides)
    assert any(message in x for x in validate(tmp_path))


def test_modified_review_document_fails(tmp_path):
    _status(tmp_path, shipped=6)
    _record(tmp_path)
    _write(tmp_path, "docs/reviews/p5-implementation.md", "Changed evidence")
    assert any("digest does not match" in x for x in validate(tmp_path))


def test_duplicate_phase_heading_fails(tmp_path):
    _status(tmp_path)
    roadmap = tmp_path / "docs/roadmap.md"
    roadmap.write_text(roadmap.read_text() + "\n## P5 — Duplicate · PLANNED\n")
    assert any("duplicate roadmap phase" in x for x in validate(tmp_path))


def test_skipped_phase_fails(tmp_path):
    _status(tmp_path)
    for path in (tmp_path / "docs/roadmap.md", tmp_path / "README.md"):
        lines = path.read_text().splitlines()
        path.write_text("\n".join(line.replace("PLANNED", "SHIPPED") if line.startswith(("## P6 ", "| P6 ")) else line for line in lines))
    _record(tmp_path, "P6")
    assert any("earlier phase" in x for x in validate(tmp_path))


def test_symlink_evidence_fails(tmp_path):
    _status(tmp_path, shipped=6)
    _record(tmp_path)
    document = tmp_path / "docs/reviews/p5-implementation.md"
    target = _write(tmp_path, "unrelated.md", document.read_text())
    document.unlink()
    document.symlink_to(target)
    assert any("symbolic links" in x for x in validate(tmp_path))


def test_duplicate_json_field_fails(tmp_path):
    _status(tmp_path, shipped=6)
    path = _record(tmp_path)
    path.write_text(path.read_text().replace('{"schema_version": 1,', '{"schema_version": 1, "schema_version": 1,'))
    assert any("duplicate JSON field" in x for x in validate(tmp_path))
