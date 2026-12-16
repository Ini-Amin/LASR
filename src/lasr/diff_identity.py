"""Content-addressed identity for unified diffs.

Read-only: computes a stable SHA-256 over normalized diff text and extracts
file names and line counts. It never applies, stages, or commits a patch.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_DIFF_GIT = re.compile(r"^diff --git a/(.+) b/(.+)$")


@dataclass(frozen=True)
class DiffIdentity:
    sha256: str
    files: tuple[str, ...]
    added_lines: int
    removed_lines: int
    bytes: int

    def to_dict(self) -> dict[str, object]:
        return {"sha256": self.sha256, "files": list(self.files),
                "added_lines": self.added_lines,
                "removed_lines": self.removed_lines, "bytes": self.bytes}


def normalize_diff(text: str) -> str:
    """Normalize line endings and ensure a trailing newline."""
    normalized = str(text).replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.strip():
        return ""
    if not normalized.endswith("\n"):
        normalized += "\n"
    return normalized


def diff_identity_from_text(diff_text: str) -> DiffIdentity:
    normalized = normalize_diff(diff_text)
    data = normalized.encode("utf-8")
    files: list[str] = []
    added = removed = 0
    for line in normalized.splitlines():
        match = _DIFF_GIT.match(line)
        if match:
            path = match.group(2)
            if path not in files:
                files.append(path)
            continue
        if line.startswith("+++ b/"):
            path = line[6:]
            if path not in files:
                files.append(path)
            continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    return DiffIdentity(hashlib.sha256(data).hexdigest(), tuple(files),
                        added, removed, len(data))


def git_diff_text(repo: str | Path, base: str = "HEAD", *,
                  cached: bool = False) -> str:
    root = Path(repo).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("repository path must be a directory")
    args = ["git", "-C", str(root), "diff", "--no-color", "--no-ext-diff"]
    if cached:
        args.append("--cached")
    args.extend([base, "--"])
    try:
        result = subprocess.run(args, check=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, shell=False)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError("path must be an accessible Git working tree") from exc
    return result.stdout.decode("utf-8", "replace")


def working_tree_diff_identity(repo: str | Path, base: str = "HEAD", *,
                               cached: bool = False) -> DiffIdentity:
    return diff_identity_from_text(git_diff_text(repo, base, cached=cached))


def verify_diff_identity(diff_text: str, expected_sha256: str) -> bool:
    return diff_identity_from_text(diff_text).sha256 == str(expected_sha256)
