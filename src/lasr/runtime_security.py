"""Runtime security controls: never-list and sandbox resource limits.

The never-list is a deterministic pattern list of paths, shell commands,
and hosts the agent must never touch. It is enforced at the execution gate
for every tool call (shell, file tools, http/browser URLs). Pattern matching
is best-effort defense in depth, not an OS sandbox: a shell script can still
construct paths dynamically.

Sandbox limits are POSIX resource limits (CPU, address space, file size,
open files, optional process count) plus a bounded shell output cap. They
limit accidents and runaway commands; they are not container or OS
isolation. An optional bubblewrap backend (``--sandbox-backend``) can wrap
shell commands with a read-only system bind, a read-write workspace, and a
private ``/tmp``; it falls back honestly to ``none`` when unavailable. The
optional ``docker`` backend runs commands in an ephemeral container with the
workspace bind-mounted read-write and only a ``/bin/sh`` image; codemode runs
with networking disabled.
"""
from __future__ import annotations

import fnmatch
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

class NeverListError(ValueError):
    """Invalid never-list configuration."""

DEFAULT_NEVER_PATHS: tuple[str, ...] = (
    "~/.ssh", "~/.ssh/**",
    "~/.aws", "~/.aws/**",
    "~/.gnupg", "~/.gnupg/**",
    "~/.config/lasr", "~/.config/lasr/**",
    "~/.config/agent-secrets", "~/.config/agent-secrets/**",
    "~/.netrc", "~/.git-credentials",
    "~/.docker/config.json", "~/.kube/config",
    "~/.bash_history", "~/.zsh_history",
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/**",
    "**/.env", "**/.env.*",
    "**/identity_jars.json", "**/browser-profile", "**/browser-profile/**",
)
DEFAULT_NEVER_COMMANDS: tuple[str, ...] = (
    r"(?:^|[;&|]\s*)rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/|~)(?:\s|$|\*)",
    r"(?:^|[;&|]\s*)(?:shutdown|reboot|halt|poweroff)\b",
    r"(?:^|[;&|]\s*)mkfs(?:\.\w+)?\b",
    r"(?:^|[;&|]\s*)dd\s+[^;&|]*\bof=/dev/",
    r"(?:^|[;&|]\s*)chmod\s+-R\s+777\s+/(?:\s|$)",
    r":\s*\(\s*\)\s*\{",
)
DEFAULT_NEVER_HOSTS: tuple[str, ...] = ()

@dataclass(frozen=True)
class NeverListViolation:
    kind: str  # path | command | host
    pattern: str
    value: str
    message: str

def _home() -> str:
    return os.path.expanduser("~")

def _expand_token(token: str, cwd: str) -> str:
    value = token.strip()
    home = _home()
    value = value.replace("${HOME}", home).replace("$HOME", home)
    value = os.path.expanduser(value)
    if not os.path.isabs(value):
        value = os.path.join(cwd, value)
    return os.path.normpath(value)

def _match_path(path: str, pattern: str) -> bool:
    expanded = os.path.expanduser(pattern)
    if expanded.startswith("**/"):
        suffix = expanded[3:]
        return (fnmatch.fnmatch(path, "*" + suffix)
                or fnmatch.fnmatch(os.path.basename(path), suffix))
    if expanded.endswith("/**"):
        base = os.path.normpath(expanded[:-3])
        return path == base or path.startswith(base + os.sep)
    if os.path.isabs(expanded):
        return path == os.path.normpath(expanded) or fnmatch.fnmatch(path, expanded)
    return (path == expanded or path.endswith(os.sep + expanded)
            or fnmatch.fnmatch(path, expanded)
            or fnmatch.fnmatch(os.path.basename(path), expanded))

def _candidate_tokens(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        tokens = command.split()
    candidates: list[str] = []
    for token in tokens:
        token = token.strip()
        if not token or all(c in ";&|<>" for c in token):
            continue
        token = token.lstrip("<>|&;")
        if not token:
            continue
        candidates.append(token)
        if "=" in token:
            _, _, value = token.partition("=")
            if value:
                candidates.append(value)
    return candidates

def _raw_wildcard_match(command: str, pattern: str) -> bool:
    """Match a ``**/name`` pattern inside a quoted command string."""
    expanded = os.path.expanduser(pattern)
    if not expanded.startswith("**/"):
        return False
    suffix = expanded[3:]
    regex = re.escape(suffix).replace(r"\*", r"[^\s'\")]*")
    return bool(re.search(r"(?:^|[\s'\"(/=])" + regex + r"(?:$|[\s'\")])",
                          command))

@dataclass(frozen=True)
class NeverList:
    """Patterns the agent must never access. Additive with built-in defaults."""

    paths: tuple[str, ...] = DEFAULT_NEVER_PATHS
    commands: tuple[str, ...] = DEFAULT_NEVER_COMMANDS
    hosts: tuple[str, ...] = DEFAULT_NEVER_HOSTS

    def __post_init__(self) -> None:
        for name in ("paths", "commands", "hosts"):
            values = tuple(str(value).strip() for value in getattr(self, name)
                           if str(value).strip())
            object.__setattr__(self, name, values)
        for pattern in self.commands:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise NeverListError(
                    f"invalid never-list command regex {pattern!r}: {exc}") from exc

    @classmethod
    def default(cls) -> "NeverList":
        return cls()

    @classmethod
    def load(cls, path: str | Path | None = None) -> "NeverList":
        if path is None:
            return cls()
        source = Path(path)
        try:
            text = source.read_text(encoding="utf-8")
        except OSError as exc:
            raise NeverListError(f"cannot read never-list {source}: {exc}") from exc
        stripped = text.strip()
        if not stripped:
            return cls()
        paths: list[str] = []
        commands: list[str] = []
        hosts: list[str] = []
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                data = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise NeverListError(
                    f"invalid never-list JSON {source}: {exc}") from exc
            if isinstance(data, list):
                if not all(isinstance(item, str) and item.strip() for item in data):
                    raise NeverListError("never-list JSON list must contain strings")
                paths.extend(item.strip() for item in data)
            elif isinstance(data, dict):
                unknown = set(data) - {"paths", "commands", "hosts"}
                if unknown:
                    raise NeverListError(
                        f"unknown never-list keys: {', '.join(sorted(unknown))}")
                for key, target in (("paths", paths), ("commands", commands),
                                    ("hosts", hosts)):
                    value = data.get(key, [])
                    if not isinstance(value, list) or not all(
                            isinstance(item, str) and item.strip() for item in value):
                        raise NeverListError(
                            f"never-list {key} must be a list of non-empty strings")
                    target.extend(item.strip() for item in value)
            else:
                raise NeverListError("never-list JSON must be an object or list")
        else:
            for lineno, raw_line in enumerate(text.splitlines(), 1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                lowered = line.lower()
                if lowered.startswith("path:"):
                    value = line.split(":", 1)[1].strip()
                    if not value:
                        raise NeverListError(f"empty path on line {lineno}")
                    paths.append(value)
                elif lowered.startswith(("cmd:", "command:")):
                    value = line.split(":", 1)[1].strip()
                    if not value:
                        raise NeverListError(f"empty command on line {lineno}")
                    commands.append(value)
                elif lowered.startswith("host:"):
                    value = line.split(":", 1)[1].strip()
                    if not value:
                        raise NeverListError(f"empty host on line {lineno}")
                    hosts.append(value)
                else:
                    paths.append(line)
        return cls(
            paths=tuple(dict.fromkeys((*DEFAULT_NEVER_PATHS, *paths))),
            commands=tuple(dict.fromkeys((*DEFAULT_NEVER_COMMANDS, *commands))),
            hosts=tuple(dict.fromkeys((*DEFAULT_NEVER_HOSTS, *hosts))),
        )

    def to_dict(self) -> dict[str, list[str]]:
        return {"paths": list(self.paths), "commands": list(self.commands),
                "hosts": list(self.hosts)}

    def summary(self) -> dict[str, int]:
        return {"paths": len(self.paths), "commands": len(self.commands),
                "hosts": len(self.hosts)}

    def check_path(self, path: str, cwd: str | Path | None = None) -> NeverListViolation | None:
        if not isinstance(path, str) or not path.strip():
            return None
        base = str(cwd or os.getcwd())
        expanded = _expand_token(path, base)
        for pattern in self.paths:
            if _match_path(expanded, pattern):
                return NeverListViolation(
                    "path", pattern, path,
                    f"path {path!r} matches never-list pattern {pattern!r}")
        return None

    def check_shell(self, command: str, cwd: str | Path | None = None) -> NeverListViolation | None:
        if not isinstance(command, str) or not command.strip():
            return None
        normalized = "\n".join(line.strip() for line in command.strip().splitlines())
        probe = re.sub(r"[\"']", "", normalized)
        for pattern in self.commands:
            if re.search(pattern, probe, re.I | re.M):
                return NeverListViolation(
                    "command", pattern, command,
                    f"command matches never-list pattern {pattern!r}")
        # Normalized shell-token check for destructive rm -rf / or ~ variants
        # (leading whitespace, newlines, -fr, separated flags, quoted operand).
        for line in re.split(r"[;&|\n]", probe):
            words = line.strip().split()
            while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
                words.pop(0)
            if words and os.path.basename(words[0]) == "rm":
                flags = [word for word in words[1:] if word.startswith("-")]
                has_r = any("r" in flag.lower() or "recursive" in flag.lower()
                            for flag in flags)
                has_f = any("f" in flag.lower() or "force" in flag.lower()
                            for flag in flags)
                operands = [word for word in words[1:] if not word.startswith("-")]
                if has_r and has_f and any(op in {"/", "~"} for op in operands):
                    return NeverListViolation(
                        "command", "rm -rf /", command,
                        "command matches never-list pattern 'rm -rf /'")
        base = str(cwd or os.getcwd())
        for token in _candidate_tokens(probe):
            expanded = _expand_token(token, base)
            candidates = [expanded]
            if any(ch in expanded for ch in "*?["):
                try:
                    candidates.extend(glob.glob(expanded))
                except (OSError, ValueError):
                    pass
            for candidate in candidates:
                for pattern in self.paths:
                    if _match_path(candidate, pattern):
                        return NeverListViolation(
                            "path", pattern, token,
                            f"command references never-list path {token!r} "
                            f"(pattern {pattern!r})")
        for pattern in self.paths:
            expanded = os.path.expanduser(pattern)
            if any(ch in pattern for ch in "*?["):
                if _raw_wildcard_match(command, pattern):
                    return NeverListViolation(
                        "path", pattern, command,
                        f"command references never-list path matching {pattern!r}")
                continue
            for literal in {pattern, expanded}:
                if literal and literal in command:
                    return NeverListViolation(
                        "path", pattern, literal,
                        f"command references never-list path {literal!r}")
        return None

    def check_host(self, host: str | None) -> NeverListViolation | None:
        if not host:
            return None
        normalized = str(host).strip().lower().rstrip(".")
        if normalized.startswith("[") and normalized.endswith("]"):
            normalized = normalized[1:-1]
        elif normalized.count(":") == 1:
            normalized = normalized.split(":", 1)[0]
        for pattern in self.hosts:
            candidate = pattern.strip().lower().rstrip(".")
            if normalized == candidate or fnmatch.fnmatch(normalized, candidate):
                return NeverListViolation(
                    "host", pattern, normalized,
                    f"host {normalized!r} matches never-list pattern {pattern!r}")
        return None

@dataclass(frozen=True)
class SandboxLimits:
    """POSIX resource limits and shell output cap. Not OS isolation."""

    cpu_seconds: int = 60
    memory_bytes: int = 512 * 1024 * 1024
    file_size_bytes: int = 16 * 1024 * 1024
    open_files: int = 64
    processes: int | None = None
    max_output_bytes: int = 1_000_000

    def __post_init__(self) -> None:
        for name in ("cpu_seconds", "memory_bytes", "file_size_bytes",
                     "open_files", "max_output_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.processes is not None and (
                isinstance(self.processes, bool)
                or not isinstance(self.processes, int)
                or self.processes < 0):
            raise ValueError("processes must be a non-negative integer or None")

    def to_dict(self) -> dict[str, Any]:
        return {
            "cpu_seconds": self.cpu_seconds,
            "memory_bytes": self.memory_bytes,
            "file_size_bytes": self.file_size_bytes,
            "open_files": self.open_files,
            "processes": self.processes,
            "max_output_bytes": self.max_output_bytes,
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "SandboxLimits":
        if not isinstance(data, Mapping):
            raise ValueError("sandbox limits must be a mapping")
        allowed = {"cpu_seconds", "memory_bytes", "file_size_bytes",
                   "open_files", "processes", "max_output_bytes"}
        unknown = set(data) - allowed
        if unknown:
            raise ValueError(f"unknown sandbox limit keys: {', '.join(sorted(unknown))}")
        return cls(**{key: data[key] for key in allowed if key in data})

    @classmethod
    def load(cls, path: str | Path) -> "SandboxLimits":
        source = Path(path)
        try:
            text = source.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"cannot read sandbox limits {source}: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid sandbox limits JSON {source}: {exc}") from exc
        return cls.from_mapping(data)

    def merge(self, overrides: Mapping[str, Any]) -> "SandboxLimits":
        data = self.to_dict()
        data.update({key: value for key, value in overrides.items()
                     if value is not None})
        return SandboxLimits.from_mapping(data)

    def shell_prefix(self) -> str:
        """POSIX sh ulimit prefix applied before the model command."""
        parts = [
            f"ulimit -t {self.cpu_seconds} 2>/dev/null",
            f"ulimit -v {max(1, self.memory_bytes // 1024)} 2>/dev/null",
            f"ulimit -f {max(1, self.file_size_bytes // 1024)} 2>/dev/null",
            f"ulimit -n {self.open_files} 2>/dev/null",
        ]
        if self.processes is not None:
            parts.append(f"ulimit -u {self.processes} 2>/dev/null")
        return "; ".join(parts) + "; "


SANDBOX_BACKENDS = ("none", "auto", "bwrap", "docker")
DEFAULT_DOCKER_IMAGE = "python:3.12-slim"


def _docker_unavailable(requested: str, reason: str, image: str) -> dict[str, Any]:
    return {"requested": requested, "backend": "none", "available": False,
            "os_sandbox": False, "required": True, "failed": True,
            "reason": reason, "image": image}


def detect_os_sandbox(preferred: str = "none", *,
                      image: str | None = None) -> dict[str, Any]:
    """Detect an optional OS sandbox backend; honest when absent.

    ``none`` disables OS isolation (POSIX rlimits still apply). ``auto``
    uses bubblewrap when it is installed and its probe succeeds, otherwise
    falls back to ``none`` with a reason. ``bwrap`` requests bubblewrap
    explicitly but still falls back honestly when missing or unusable.
    ``docker`` requests container isolation and requires a running Docker
    daemon plus the configured image.
    """
    requested = str(preferred or "none").strip().lower()
    if requested not in SANDBOX_BACKENDS:
        raise ValueError(
            f"sandbox backend must be one of {', '.join(SANDBOX_BACKENDS)}")
    if requested == "none":
        return {"requested": "none", "backend": "none", "available": False,
                "os_sandbox": False, "required": False, "failed": False,
                "reason": "disabled by operator"}
    if requested == "docker":
        selected_image = str(
            image or os.environ.get("LASR_SANDBOX_IMAGE", "")
            or DEFAULT_DOCKER_IMAGE).strip() or DEFAULT_DOCKER_IMAGE
        path = shutil.which("docker")
        if not path:
            return _docker_unavailable(
                requested, "docker not found on PATH", selected_image)
        try:
            info_probe = subprocess.run(
                [path, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, text=True, timeout=5)
        except Exception as exc:
            return _docker_unavailable(
                requested,
                f"docker probe failed: {type(exc).__name__}: {exc}",
                selected_image)
        if info_probe.returncode != 0:
            detail = (info_probe.stderr or info_probe.stdout or "").strip()[:200]
            return _docker_unavailable(
                requested,
                f"docker probe failed: {detail or info_probe.returncode}",
                selected_image)
        try:
            image_probe = subprocess.run(
                [path, "image", "inspect", selected_image],
                capture_output=True, text=True, timeout=5)
        except Exception as exc:
            return _docker_unavailable(
                requested,
                f"docker image probe failed: {type(exc).__name__}: {exc}",
                selected_image)
        if image_probe.returncode != 0:
            detail = (image_probe.stderr or image_probe.stdout or "").strip()[:200]
            return _docker_unavailable(
                requested,
                f"docker image not found: {selected_image}"
                + (f" ({detail})" if detail else ""),
                selected_image)
        return {"requested": requested, "backend": "docker", "available": True,
                "os_sandbox": True, "required": True, "failed": False,
                "reason": "", "image": selected_image}
    required = requested == "bwrap"
    path = shutil.which("bwrap")
    if not path:
        return {"requested": requested, "backend": "none", "available": False,
                "os_sandbox": False, "required": required, "failed": required,
                "reason": "bwrap not found on PATH"}
    try:
        probe = subprocess.run(
            [path, "--die-with-parent", "--unshare-all", "--share-net",
             "--ro-bind", "/", "/", "--", "/bin/sh", "-c", "true"],
            capture_output=True, text=True, timeout=5)
    except Exception as exc:  # probe failure falls back honestly for auto
        return {"requested": requested, "backend": "none", "available": False,
                "os_sandbox": False, "required": required, "failed": required,
                "reason": f"bwrap probe failed: {type(exc).__name__}: {exc}"}
    if probe.returncode != 0:
        detail = (probe.stderr or probe.stdout or "").strip()[:200]
        return {"requested": requested, "backend": "none", "available": False,
                "os_sandbox": False, "required": required, "failed": required,
                "reason": f"bwrap probe failed: {detail or probe.returncode}"}
    return {"requested": requested, "backend": "bwrap", "available": True,
            "os_sandbox": True, "required": required, "failed": False,
            "reason": ""}


def bwrap_argv(workspace: str | Path, inner_argv: Sequence[str], *,
               chdir: str | Path | None = None,
               ro_paths: Sequence[str | Path] = (),
               share_net: bool = True) -> list[str]:
    """Build a bubblewrap argv with a read-write workspace and read-only system."""
    workspace = str(Path(workspace).resolve())
    args = ["bwrap", "--die-with-parent", "--unshare-all"]
    if share_net:
        args.append("--share-net")
    args += ["--tmpfs", "/tmp",
             "--bind", workspace, workspace,
             "--chdir", str(Path(chdir or workspace).resolve()),
             "--dev", "/dev", "--proc", "/proc"]
    seen: set[str] = set()
    for raw in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", *ro_paths):
        path = str(Path(raw))
        if path in seen or not os.path.exists(path):
            continue
        seen.add(path)
        args += ["--ro-bind", path, path]
    args += ["--", *[str(part) for part in inner_argv]]
    return args


def docker_argv(workspace: str | Path, inner_argv: Sequence[str], *,
                image: str = DEFAULT_DOCKER_IMAGE,
                chdir: str | Path | None = None,
                network: str = "none",
                ro_paths: Sequence[str | Path] = (),
                interactive: bool = False,
                env: Mapping[str, str] | None = None,
                memory_bytes: int | None = None) -> list[str]:
    """Build an ephemeral Docker argv with a read-write workspace mount."""
    workspace = str(Path(workspace).resolve())
    workdir = str(Path(chdir or workspace).resolve())
    args = ["docker", "run", "--rm"]
    if interactive:
        args.append("-i")
    args += [
        "--network", str(network),
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "256",
        "--user", f"{os.getuid()}:{os.getgid()}",
    ]
    if memory_bytes is not None and int(memory_bytes) > 0:
        args += ["--memory", str(int(memory_bytes))]
    for key, value in sorted((env or {}).items()):
        name = str(key).strip()
        if name:
            args += ["-e", name]
    args += [
        "-v", f"{workspace}:{workspace}:rw,z",
        "-w", workdir,
    ]
    seen: set[str] = {workspace}
    for raw in ro_paths:
        path = str(Path(raw).resolve())
        if path in seen or not os.path.exists(path):
            continue
        seen.add(path)
        args += ["-v", f"{path}:{path}:ro,z"]
    args += [str(image), *[str(part) for part in inner_argv]]
    return args
