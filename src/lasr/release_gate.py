"""Offline documentation and release-evidence gate; does not execute security tasks."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

PHASES = tuple(f"P{i}" for i in range(9))
LEGACY_PHASES = frozenset(PHASES[:5])
_HEADING = re.compile(r"^## (P\d+) — [^\n]+ · (PLANNED|SHIPPED)[ \t]*$")
_ROW = re.compile(r"^\| (P\d+) — [^|]+ \| \*\*(PLANNED|SHIPPED)\*\* \|")
_SHA = re.compile(r"[0-9a-f]{40}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_CI = re.compile(r"https://github\.com/Ini-Amin/LASR/actions/runs/[1-9][0-9]*")
_LOCAL_HOME_PATH = re.compile(r"(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/)")


def _unique_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _read(root: Path, relative: str, prefix: str) -> bytes:
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts or "\\" in relative:
        raise ValueError("invalid relative evidence path")
    expected = PurePosixPath(prefix)
    if not path.is_relative_to(expected) or path == expected:
        raise ValueError(f"evidence path must be under {prefix}")
    candidate = root.joinpath(*path.parts)
    # Evidence is repository-local, not a link to a different file.
    current = root
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("symbolic links are not accepted as evidence")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("evidence must be a regular repository file")
    return resolved.read_bytes()


def _document(root: Path, entry: Any, prefix: str, label: str) -> None:
    if not isinstance(entry, dict):
        raise ValueError(f"{label} evidence must be an object")
    relative, digest = entry.get("path"), entry.get("sha256")
    if not isinstance(relative, str) or not _text(relative) \
            or not relative.endswith(".md"):
        raise ValueError(f"{label} must reference a Markdown evidence document")
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError(f"{label} requires a SHA-256 digest")
    data = _read(root, relative, prefix)
    if not data.strip():
        raise ValueError(f"{label} evidence document is empty")
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{label} evidence digest does not match")
    text = data.decode("utf-8", errors="replace")
    if _LOCAL_HOME_PATH.search(text):
        raise ValueError(f"{label} evidence document contains a local home directory path")


def _review(root: Path, phase: str) -> None:
    relative = f"docs/reviews/{phase.lower()}-release.json"
    record = json.loads(_read(root, relative, "docs/reviews"), object_pairs_hook=_unique_json)
    if not isinstance(record, dict):
        raise ValueError("release record must be an object")
    if type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        raise ValueError("unsupported release record schema")
    if record.get("phase") != phase:
        raise ValueError("release record phase mismatch")
    if record.get("stage") != "implementation" or record.get("verdict") != "pass":
        raise ValueError("an implementation review with PASS is required; design reviews are insufficient")
    if not _text(record.get("reviewer")):
        raise ValueError("reviewer identification is required")
    if record.get("review_mode") not in ("in_session", "independent"):
        raise ValueError("review mode must be declared")
    revision = record.get("implementation_revision")
    if not isinstance(revision, str) or not _SHA.fullmatch(revision):
        raise ValueError("full implementation commit SHA is required")
    ci = record.get("ci_run_url")
    if not isinstance(ci, str) or not _CI.fullmatch(ci):
        raise ValueError("repository CI run URL is required")
    if record.get("ci_conclusion") != "success":
        raise ValueError("successful CI conclusion must be recorded")
    _document(root, record.get("review_document"), "docs/reviews", "review")
    _document(root, record.get("benchmark_document"), "docs/benchmarks", "benchmark")
    limitations = record.get("limitations")
    if not isinstance(limitations, list) or any(not _text(x) for x in limitations):
        raise ValueError("limitations must be an explicit list of nonempty strings")
    findings = record.get("findings")
    if not isinstance(findings, list):
        raise ValueError("findings must be an explicit list")
    seen = set()
    for finding in findings:
        if not isinstance(finding, dict) or not _text(finding.get("id")):
            raise ValueError("finding requires an ID")
        fid = finding["id"]
        if fid in seen:
            raise ValueError(f"duplicate finding ID: {fid}")
        seen.add(fid)
        severity, state = finding.get("severity"), finding.get("status")
        if severity not in ("critical", "high", "medium", "low", "informational"):
            raise ValueError(f"invalid severity for {fid}")
        if state not in ("open", "resolved", "accepted"):
            raise ValueError(f"invalid status for {fid}")
        if severity in ("critical", "high") and state != "resolved":
            raise ValueError(f"unresolved critical/high finding: {fid}")
        if state in ("resolved", "accepted") and not _text(finding.get("resolution")):
            raise ValueError(f"resolution or acceptance rationale missing: {fid}")


def _roadmap_declaration(line: str) -> tuple[str | None, str | None, str | None]:
    """Return (phase, status, error) for a roadmap heading line."""
    if not (line.startswith("## P") and len(line) > 4 and line[4].isdigit()):
        return None, None, None
    rest = line[4:]
    if " — " not in rest:
        return None, None, f"invalid roadmap phase heading: {line}"
    number, text = rest.split(" — ", 1)
    if len(number) != 1 or not number.isdigit() or number not in "012345678":
        return None, None, f"invalid roadmap phase heading: {line}"
    phase = f"P{number}"
    body = text.rstrip()
    if " · " not in body:
        return None, None, f"invalid roadmap phase heading: {line}"
    title, status = body.rsplit(" · ", 1)
    if not title.strip():
        return phase, None, f"invalid roadmap phase heading: {line}"
    if status not in ("SHIPPED", "PLANNED"):
        return phase, None, f"invalid roadmap phase heading: {line}"
    return phase, status, None


def _readme_declaration(line: str) -> tuple[str | None, str | None, str | None]:
    """Return (phase, status, error) for a README status row."""
    if not (line.startswith("| P") and len(line) > 3 and line[3].isdigit()):
        return None, None, None
    rest = line[3:]
    if " — " not in rest:
        return None, None, f"invalid README phase row: {line}"
    number, text = rest.split(" — ", 1)
    if len(number) != 1 or not number.isdigit() or number not in "012345678":
        return None, None, f"invalid README phase row: {line}"
    phase = f"P{number}"
    if " | **" not in text:
        return phase, None, f"invalid README phase row: {line}"
    title, row = text.split(" | **", 1)
    if "|" in title:
        return phase, None, f"invalid README phase row: {line}"
    if "** |" not in row:
        return phase, None, f"invalid README phase row: {line}"
    status, _trailing = row.split("** |", 1)
    if status not in ("SHIPPED", "PLANNED"):
        return phase, None, f"invalid README phase row: {line}"
    if not title.strip():
        return phase, None, f"invalid README phase row: {line}"
    return phase, status, None


def _validate_claim_matrix(root: Path) -> list[str]:
    """Verify every repository path cited in docs/claim-to-evidence-matrix.md exists."""
    matrix_path = root / "docs" / "claim-to-evidence-matrix.md"
    if not matrix_path.is_file():
        return []
    errors: list[str] = []
    text = matrix_path.read_text(encoding="utf-8", errors="replace")
    if _LOCAL_HOME_PATH.search(text):
        errors.append("claim-to-evidence-matrix.md contains a local home directory path")
    path_re = re.compile(r"`((?:src|tests|scripts|docs)/[A-Za-z0-9_./-]+)`")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("|") or line.startswith("|---"):
            continue
        cited = path_re.findall(line)
        for rel in cited:
            target = root / rel
            if not target.is_file():
                errors.append(
                    f"claim-to-evidence-matrix.md:{lineno}: missing cited file {rel}"
                )
        if "**SHIPPED**" in line:
            has_src = any(p.startswith("src/") for p in cited)
            has_test = any(p.startswith("tests/") for p in cited)
            if not has_src or not has_test:
                errors.append(
                    f"claim-to-evidence-matrix.md:{lineno}: SHIPPED row must cite both src/ and tests/ files"
                )
    return errors


def validate(root: Path) -> list[str]:
    """Check release claims and evidence metadata, not the truth of review assertions."""
    root = root.resolve()
    errors: list[str] = []
    roadmap: dict[str, Any] = {}
    sections: dict[str, Any] = {}
    readme: dict[str, Any] = {}
    try:
        roadmap_text = _read(root, "docs/roadmap.md", "docs").decode("utf-8")
        readme_text = _read(root, "README.md", ".").decode("utf-8")
    except (OSError, UnicodeError, ValueError) as exc:
        return [f"cannot read release status documents: {exc}"]

    current = None
    for line in roadmap_text.splitlines():
        if line.startswith("## "):
            current = None
            phase, status, error = _roadmap_declaration(line)
            if error:
                errors.append(error)
                continue
            if phase is None:
                continue
            if phase in roadmap:
                errors.append(f"duplicate roadmap phase: {phase}")
            if status is None:
                continue
            roadmap[phase] = status
            sections.setdefault(phase, [])
            current = phase
        elif current:
            sections[current].append(line)
    for line in readme_text.splitlines():
        phase, status, error = _readme_declaration(line)
        if error:
            errors.append(error)
            continue
        if phase is None:
            continue
        if phase in readme:
            errors.append(f"duplicate README phase: {phase}")
        if status is not None:
            readme[phase] = status

    earlier_planned = False
    for phase in PHASES:
        status = roadmap.get(phase)
        if status is None or phase not in readme:
            errors.append(f"{phase}: missing roadmap or README status")
            continue
        if status != readme[phase]:
            errors.append(f"{phase}: README/roadmap status mismatch")
        if status == "PLANNED":
            earlier_planned = True
            continue
        if earlier_planned:
            errors.append(f"{phase}: an earlier phase is still PLANNED")
        if phase in LEGACY_PHASES:
            continue
        checks = [line for line in sections[phase] if re.match(r"^\s*[-*]\s+\[[ xX]\]", line)]
        if not checks:
            errors.append(f"{phase}: acceptance checklist missing")
        if any(re.match(r"^\s*[-*]\s+\[ \]", line) for line in checks):
            errors.append(f"{phase}: unchecked acceptance criteria")
        try:
            _review(root, phase)
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            errors.append(f"{phase}: release evidence rejected: {exc}")
    errors.extend(_validate_claim_matrix(root))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    errors = validate(args.root)
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print("PASS: release status and evidence metadata are consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
