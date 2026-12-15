"""Verify an already-finalized local report; no task or network execution."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .redaction import FinalizedArtifact
from .report_export import _validate_json

MAX_REPORT_BYTES = 4 * 1024 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")
_FIELDS = frozenset({
    "artifact_type", "content", "source_sha256", "output_sha256",
    "redactions_applied", "finalized_at",
})


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _nonfinite(_: str) -> Any:
    raise ValueError("non-finite JSON number")


@dataclass(frozen=True)
class ReportInspection:
    artifact: FinalizedArtifact
    output_digest_matches: bool


def inspect_finalized_report(data: bytes) -> ReportInspection:
    """Check local JSON structure and output digest.

    A matching digest does not authenticate the author or verify the source
    hash, redaction completeness, or security claims. The caller must not
    treat this result as permission to publish confidential content.
    """
    if type(data) is not bytes:
        raise TypeError("report data must be bytes")
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError("report exceeds inspection limit")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                           parse_constant=_nonfinite)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid report encoding or nesting") from exc
    if type(value) is not dict or set(value) != _FIELDS:
        raise ValueError("invalid finalized report fields")
    if value["artifact_type"] not in ("report_draft", "completed_task"):
        raise ValueError("invalid artifact type")
    for key in ("source_sha256", "output_sha256"):
        if not isinstance(value[key], str) or not _DIGEST.fullmatch(value[key]):
            raise ValueError("invalid report digest")
    if type(value["redactions_applied"]) is not int or value["redactions_applied"] < 0:
        raise ValueError("invalid redaction count")
    stamp = value["finalized_at"]
    if not isinstance(stamp, str):
        raise ValueError("invalid finalization timestamp")
    try:
        timestamp = datetime.fromisoformat(stamp)
    except ValueError as exc:
        raise ValueError("invalid finalization timestamp") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("timestamp requires a timezone")
    _validate_json(value["content"])
    artifact = FinalizedArtifact(**value)
    try:
        matches = artifact.verify_output()
    except (UnicodeError, OverflowError, RecursionError) as exc:
        raise ValueError("invalid report content") from exc
    return ReportInspection(artifact, matches)
