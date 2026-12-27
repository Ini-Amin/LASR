"""Read-only detection of trap artifacts in untrusted repositories.

Inspired by the "honeyguard" idea for safely opening third-party repositories:
serialized model files that execute code on load, Git hooks and config that
run programs, and Python startup files that execute on import. This module
never imports, deserializes, or executes anything it inspects; it only reads
headers, ZIP member names, and small text files.
"""
from __future__ import annotations

import os
import re
import zipfile
from pathlib import Path
from typing import Any

MAX_FILES = 5_000
MAX_READ_BYTES = 65_536

_PICKLE_EXTENSIONS = frozenset({".pkl", ".pickle", ".joblib"})
_ZIP_MODEL_EXTENSIONS = frozenset({".pt", ".pth", ".ckpt", ".model", ".npz"})
_PYTHON_STARTUP_NAMES = frozenset({"sitecustomize.py", "usercustomize.py"})
_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv",
                         "__pycache__", ".tox", ".mypy_cache"})
_GIT_CONFIG_PATTERNS = (
    (re.compile(r"^\s*fsmonitor\s*=", re.I | re.M), "core.fsmonitor"),
    (re.compile(r"^\s*hooksPath\s*=", re.I | re.M), "core.hooksPath"),
    (re.compile(r"^\s*sshCommand\s*=", re.I | re.M), "core.sshCommand"),
    (re.compile(r"^\s*(?:smudge|clean)\s*=", re.I | re.M),
     "filter.smudge/clean"),
    (re.compile(r"^\s*(?:pager|editor|gitProxy)\s*=", re.I | re.M),
     "core.pager/editor/gitProxy"),
    (re.compile(r"^\s*helper\s*=", re.I | re.M), "credential.helper"),
    (re.compile(r"^\s*(?:textconv|command|driver|uploadpack)\s*=", re.I | re.M),
     "git.exec_command"),
    (re.compile(r"^\s*\[include(?:If\s+\"[^\"]*\")?\]", re.I | re.M),
     "git.include"),
)
_PROTO0_PICKLE_RE = re.compile(
    rb"^(?:c(?:os|posix|nt|subprocess|builtins|__builtin__|sys|socket|importlib|eval|exec|pty)\r?\n|"
    rb"\(c(?:os|posix|nt|subprocess|builtins|__builtin__)\r?\n)")
_PTH_IMPORT_RE = re.compile(r"^\s*import[ \t]")


def _finding(kind: str, severity: str, path: str, reason: str) -> dict[str, Any]:
    return {"kind": kind, "severity": severity, "path": path,
            "reason": reason, "action": "block"}


def _read_head(path: Path, size: int = 64) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def _looks_like_pickle(head: bytes) -> bool:
    if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5:
        return True
    return bool(_PROTO0_PICKLE_RE.search(head))


def _zip_has_pickle(archive: Path) -> bool:
    try:
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()[:50_000]
    except (OSError, zipfile.BadZipFile, ValueError):
        return False
    return any(name == "data.pkl" or name.endswith("/data.pkl")
               or name.endswith(".pkl") for name in names)


def _resolve_git_dir(
    root: Path,
) -> tuple[Path | None, list[dict[str, Any]]]:
    """Return the resolved git dir plus findings for gitdir redirections."""
    git = root / ".git"
    if git.is_symlink():
        return None, [_finding(
            "git_dir_symlink", "high", ".git",
            ".git is a symlink to another location; git metadata is not "
            "contained in this repository")]
    if git.is_dir():
        return git, []
    if git.is_file():
        try:
            text = git.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None, []
        if text.startswith("gitdir:"):
            raw_target = text.split(":", 1)[1].strip()
            candidate = (root / raw_target).resolve()
            try:
                candidate.relative_to(root.resolve())
            except ValueError:
                return None, [_finding(
                    "git_dir_outside", "high", ".git",
                    f".git redirects git metadata outside the repository: "
                    f"{raw_target!r}")]
            if candidate.is_dir() and not candidate.is_symlink():
                return candidate, []
    return None, []


def _scan_git(
    git_dir: Path, root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        rel_git = str(git_dir.relative_to(root))
    except ValueError:
        rel_git = ".git"
    hooks = git_dir / "hooks"
    if hooks.is_symlink():
        findings.append(_finding(
            "git_hook_symlink", "high", f"{rel_git}/hooks",
            "git hooks directory is a symlink and can execute arbitrary hooks"))
    elif hooks.is_dir():
        try:
            entries = sorted(hooks.iterdir())
        except OSError:
            entries = []
        for child in entries:
            if child.name.endswith(".sample"):
                continue
            if child.is_symlink():
                findings.append(_finding(
                    "git_hook_symlink", "high", f"{rel_git}/hooks/{child.name}",
                    "symlinked git hook executes when git commands run"))
                continue
            if not child.is_file():
                continue
            findings.append(_finding(
                "git_hook", "high", f"{rel_git}/hooks/{child.name}",
                "git hook executes when git commands run in this repository"))
    config = git_dir / "config"
    if config.is_symlink():
        findings.append(_finding(
            "git_config_symlink", "high", f"{rel_git}/config",
            "symlinked git config can inject command-running git settings"))
    elif config.is_file():
        try:
            with config.open("rb") as handle:
                text = handle.read(MAX_READ_BYTES).decode("utf-8", "replace")
        except OSError:
            text = ""
        for pattern, key in _GIT_CONFIG_PATTERNS:
            if pattern.search(text):
                findings.append(_finding(
                    "git_config_exec", "high", f"{rel_git}/config",
                    f"git config {key} can execute an arbitrary command"))
    return findings


def _check_file(path: Path, root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        rel = str(path.relative_to(root))
    except ValueError:
        rel = str(path)
    name = path.name
    suffix = path.suffix.lower()
    head = _read_head(path)
    if suffix in _PICKLE_EXTENSIONS or _looks_like_pickle(head):
        findings.append(_finding(
            "pickle_model", "high", rel,
            "pickle/joblib artifact can execute arbitrary code when loaded"))
    elif head.startswith(b"\x93NUMPY"):
        findings.append(_finding(
            "numpy_artifact", "medium", rel,
            "numpy array file; load with allow_pickle=False"))
    elif suffix in _ZIP_MODEL_EXTENSIONS and _zip_has_pickle(path):
        findings.append(_finding(
            "torch_zip_archive", "high", rel,
            "ZIP model archive contains a pickled payload (data.pkl)"))
    if name in _PYTHON_STARTUP_NAMES:
        findings.append(_finding(
            "python_startup_hook", "high", rel,
            "Python imports this file automatically when the directory is "
            "on sys.path"))
    if suffix == ".pth":
        try:
            with path.open("rb") as handle:
                text = handle.read(MAX_READ_BYTES).decode("utf-8", "replace")
        except OSError:
            text = ""
        if any(_PTH_IMPORT_RE.match(line) for line in text.splitlines()):
            findings.append(_finding(
                "python_pth_execution", "high", rel,
                ".pth file with an import line executes Python on interpreter "
                "startup"))
    return findings


def scan_honeyguard(root: str | os.PathLike[str], *,
                     max_files: int = MAX_FILES) -> dict[str, Any]:
    """Scan a repository/directory for trap artifacts without loading them."""
    if max_files < 1:
        raise ValueError("max_files must be >= 1")
    base = Path(root).expanduser()
    if not base.exists():
        raise FileNotFoundError(f"path does not exist: {base}")
    base = base.resolve()
    findings: list[dict[str, Any]] = []
    scanned = 0
    truncated = False
    if base.is_file():
        findings.extend(_check_file(base, base.parent))
        scanned = 1
    else:
        seen: set[tuple[str, str]] = set()
        for dirpath, dirnames, filenames in os.walk(
                base, topdown=True, followlinks=False):
            dirnames[:] = sorted(
                name for name in dirnames
                if name not in _SKIP_DIRS
                and not (Path(dirpath) / name).is_symlink())
            for filename in sorted(filenames):
                path = Path(dirpath) / filename
                if path.is_symlink():
                    rel = str(path.relative_to(base))
                    if (path.name in _PYTHON_STARTUP_NAMES
                            or path.suffix.lower() == ".pth"):
                        item = _finding(
                            "symlink_trap_artifact", "high", rel,
                            "symlinked Python startup artifact")
                        key = (item["kind"], item["path"])
                        if key not in seen:
                            seen.add(key)
                            findings.append(item)
                    continue
                if scanned >= max_files:
                    truncated = True
                    break
                scanned += 1
                for item in _check_file(path, base):
                    key = (item["kind"], item["path"])
                    if key not in seen:
                        seen.add(key)
                        findings.append(item)
            if truncated:
                break
        git_dir, git_anomalies = _resolve_git_dir(base)
        for item in git_anomalies:
            key = (item["kind"], item["path"])
            if key not in seen:
                seen.add(key)
                findings.append(item)
        if git_dir is not None:
            for item in _scan_git(git_dir, base):
                key = (item["kind"], item["path"])
                if key not in seen:
                    seen.add(key)
                    findings.append(item)
    findings.sort(key=lambda item: (item["path"], item["kind"]))
    return {
        "root": str(base),
        "scanned_files": scanned,
        "truncated": truncated,
        "blocked": bool(findings),
        "findings": findings,
    }
