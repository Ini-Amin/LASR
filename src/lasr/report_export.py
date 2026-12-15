"""Local, explicit finalization and private JSON export for human-reviewed reports."""
from __future__ import annotations

import json
import math
import os
import stat
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .redaction import FinalizedArtifact, finalize_completed_task, finalize_report_draft


def _validate_json(value: Any, depth: int = 0) -> None:
    """Reject ambiguous, cyclic, non-finite or non-JSON input before finalization."""
    if depth > 64:
        raise ValueError("report nesting exceeds the supported limit")
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise TypeError("report object keys must be strings")
            _validate_json(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _validate_json(item, depth + 1)
    elif type(value) is float:
        if not math.isfinite(value):
            raise ValueError("report contains a non-finite number")
    elif value is not None and type(value) not in (str, int, bool):
        raise TypeError("report must consist of JSON-compatible values")


def _write_private(path: Path, data: bytes) -> None:
    """Publish a new file in an existing private, operator-controlled directory.

    POSIX only. The caller must control the directory and its ancestors.
    Never follow the final directory symlink or overwrite an existing entry.
    """
    if os.name != "posix":
        raise OSError("private export requires POSIX permissions")
    if path.suffix != ".json" or path.name == ".json":
        raise ValueError("report destination must be a named JSON file")
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    tmp = ".lasr-export-" + uuid.uuid4().hex
    created = False
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise PermissionError("report directory must be owner-only")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        created = True
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp, path.name, src_dir_fd=directory, dst_dir_fd=directory,
                follow_symlinks=False)
    finally:
        try:
            if created:
                os.unlink(tmp, dir_fd=directory)
        finally:
            os.close(directory)


def export_finalized_report(path: str | Path, source: Any, *,
                            completed_task: bool = False) -> FinalizedArtifact:
    """Explicitly redact a copy, then export JSON; never export the raw source.

    Redaction is best effort, not proof that a report has no secrets.
    Review the resulting local file before sharing. No network I/O is performed.
    """
    if type(completed_task) is not bool:
        raise TypeError("completed_task must be a boolean")
    _validate_json(source)
    finalize = finalize_completed_task if completed_task else finalize_report_draft
    artifact = finalize(source)
    if not artifact.verify_output():
        raise ValueError("finalized artifact failed integrity verification")
    payload = json.dumps(asdict(artifact), ensure_ascii=True, allow_nan=False,
                         sort_keys=True, indent=2).encode("ascii") + b"\n"
    _write_private(Path(path), payload)
    return artifact
