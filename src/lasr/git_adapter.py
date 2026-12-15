from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class GitSnapshot:
    root: Path
    commit: str
    files: dict[str, str]
    changed: tuple[str, ...]
    removed: tuple[str, ...]
    skipped: tuple[str, ...] = ()


class GitRevisionAdapter:
    """Read-only Git working-tree snapshotter. It never fetches, checks out, or writes to Git."""

    def __init__(self, max_file_bytes: int = 2_000_000):
        if max_file_bytes < 1:
            raise ValueError("max_file_bytes must be positive")
        self.max_file_bytes = max_file_bytes

    @staticmethod
    def _git(root: Path, *args: str) -> bytes:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
        )
        return result.stdout

    def snapshot(self, repository: str | Path, previous_hashes: dict[str, str] | None = None) -> GitSnapshot:
        root = Path(repository).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError("repository path must be a directory")
        try:
            commit = self._git(root, "rev-parse", "--verify", "HEAD").decode().strip()
            listed = self._git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
        except (subprocess.CalledProcessError, FileNotFoundError) as exc:
            raise ValueError("path must be an accessible Git working tree") from exc
        previous = previous_hashes or {}
        files: dict[str, str] = {}
        skipped: list[str] = []
        for raw in listed.split(b"\0"):
            if not raw:
                continue
            relative = os.fsdecode(raw)
            candidate = root / relative
            try:
                if candidate.is_symlink():
                    skipped.append(relative)
                    continue
                resolved = candidate.resolve(strict=True)
                resolved.relative_to(root)
                if not resolved.is_file() or resolved.stat().st_size > self.max_file_bytes:
                    skipped.append(relative)
                    continue
                digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
                files[relative] = digest
            except (OSError, ValueError):
                skipped.append(relative)
        changed = tuple(sorted(path for path, digest in files.items() if previous.get(path) != digest))
        removed = tuple(sorted(set(previous) - set(files)))
        return GitSnapshot(root, commit, files, changed, removed, tuple(sorted(set(skipped))))
