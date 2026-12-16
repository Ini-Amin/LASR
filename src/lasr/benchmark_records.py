"""Local benchmark record ledger with hash chaining.

Records are caller-supplied local measurements (synthetic or offline unless
labelled otherwise). They are not official benchmark scores and the ledger
does not run any benchmark by itself.
"""
from __future__ import annotations

import hashlib
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .secret_hygiene import redact_value

GENESIS = "0" * 64
LABELS = ("synthetic", "offline", "external")


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _git_commit(cwd: str | Path | None = None) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(cwd or Path.cwd()), "rev-parse", "HEAD"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            shell=False)
    except (OSError, subprocess.CalledProcessError):
        return ""
    return result.stdout.decode("utf-8", "replace").strip()


def _record_hash(record: dict[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key != "record_hash"}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def load_records(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid benchmark record on line {number}: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"benchmark record on line {number} is not an object")
        records.append(record)
    return records


def record_benchmark(result: dict[str, Any], path: str | Path, *,
                     label: str = "synthetic", notes: str = "",
                     commit: str | None = None) -> dict[str, Any]:
    """Append one hash-chained record for an already-computed benchmark result."""
    if label not in LABELS:
        raise ValueError(f"label must be one of {', '.join(LABELS)}")
    if not isinstance(result, dict):
        raise TypeError("result must be a dict")
    path = Path(path)
    existing = load_records(path)
    prev_hash = existing[-1].get("record_hash", GENESIS) if existing else GENESIS
    cleaned = redact_value(result)
    result_sha256 = hashlib.sha256(_canonical(cleaned).encode("utf-8")).hexdigest()
    record: dict[str, Any] = {
        "schema_version": 1,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "kind": str(cleaned.get("benchmark") or "unknown"),
        "label": label,
        "notes": notes,
        "git_commit": commit if commit is not None else _git_commit(),
        "python_version": platform.python_version(),
        "result_sha256": result_sha256,
        "result": cleaned,
        "prev_hash": prev_hash,
    }
    record["record_hash"] = _record_hash(record)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(_canonical(record) + "\n")
    return record


def verify_records(path: str | Path) -> dict[str, Any]:
    """Verify chain links, record hashes, and result digests."""
    errors: list[str] = []
    try:
        records = load_records(path)
    except ValueError as exc:
        return {"valid": False, "records": 0, "errors": [str(exc)]}
    previous = GENESIS
    for index, record in enumerate(records):
        if record.get("prev_hash") != previous:
            errors.append(f"record {index}: prev_hash mismatch")
        expected = _record_hash(record)
        if record.get("record_hash") != expected:
            errors.append(f"record {index}: record_hash mismatch")
        result = record.get("result")
        if not isinstance(result, dict):
            errors.append(f"record {index}: result is not an object")
        else:
            digest = hashlib.sha256(_canonical(result).encode("utf-8")).hexdigest()
            if record.get("result_sha256") != digest:
                errors.append(f"record {index}: result_sha256 mismatch")
        previous = str(record.get("record_hash") or "")
    return {"valid": not errors, "records": len(records), "errors": errors}
