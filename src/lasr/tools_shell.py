"""Operator-trusted shell and workspace file tools."""
from __future__ import annotations

import os
import re
import shlex
import signal
import threading
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .leases import LeaseConflict
from .runtime_security import DEFAULT_DOCKER_IMAGE
from .secret_hygiene import redact_secrets, sanitized_shell_env
from .tools_base import (MAX_FILE_BYTES, MAX_SHELL_CHARS,
                         ToolExecutorState)

_SHELL_NET_COMMANDS = frozenset({
    "curl", "wget", "nc", "ncat", "socat", "ping", "dig", "nslookup",
    "getent", "ssh", "scp",
})
_SHELL_CMD_SEPARATORS = frozenset({
    ";", "|", "||", "&", "&&", "(", ")", "\n", "then", "do", "else", "elif",
})
_SHELL_CMD_WRAPPERS = frozenset({
    "sudo", "env", "timeout", "time", "nice", "nohup", "exec", "command",
    "xargs", "!", "if", "while", "until",
})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_TIMEOUT_DUR_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
_SUBSHELL_RE = re.compile(r"\$\(([^()]+)\)|`([^`]+)`")
_WRAPPER_FLAG_WITH_ARG = frozenset({"-s", "-k", "-u", "-C", "-n", "-P", "-I"})


def _shell_command_needs_net(raw_command: str, _depth: int = 0) -> bool:
    """Return True only when a network binary appears in command position.

    Avoids granting bwrap ``--share-net`` for shell comments (``# curl``) or
    inert string arguments (``echo curl``), while still detecting network
    binaries behind pipelines, ``&&``/``;`` chains, wrappers (``timeout``,
    ``env``, ``nohup``), or ``$(...)`` / backtick command substitutions.
    """
    if _depth > 4 or not raw_command.strip():
        return False
    try:
        lexer = shlex.shlex(raw_command, posix=True, punctuation_chars=";|&()\n")
        lexer.commenters = "#"
        lexer.whitespace_split = False
        tokens = list(lexer)
    except ValueError:
        # Unmatched quotes: strip comment-only lines and inspect command starts.
        stripped = "\n".join(
            line for line in raw_command.splitlines()
            if not line.lstrip().startswith("#"))
        return bool(re.search(
            r"(?:^|[;|&(\n])\s*(?:[A-Za-z_]\w*=\S*\s+)*"
            r"(?:(?:/\S+/)?(?:curl|wget|nc|ncat|socat|ping|dig|nslookup|"
            r"getent|ssh|scp))\b",
            stripped))
    at_cmd_pos = True
    in_timeout = False
    skip_next_arg = False
    for tok in tokens:
        for match in _SUBSHELL_RE.finditer(tok):
            inner = match.group(1) or match.group(2) or ""
            if inner and _shell_command_needs_net(inner, _depth + 1):
                return True
        if tok in _SHELL_CMD_SEPARATORS:
            at_cmd_pos = True
            in_timeout = False
            skip_next_arg = False
            continue
        if not at_cmd_pos:
            continue
        if skip_next_arg:
            skip_next_arg = False
            continue
        if _ENV_ASSIGN_RE.match(tok):
            continue
        if tok.startswith("-"):
            if tok in _WRAPPER_FLAG_WITH_ARG:
                skip_next_arg = True
            continue
        if in_timeout and _TIMEOUT_DUR_RE.match(tok):
            in_timeout = False
            continue
        base = Path(tok).name
        if base in _SHELL_CMD_WRAPPERS:
            if base == "timeout":
                in_timeout = True
            continue
        if base in _SHELL_NET_COMMANDS:
            return True
        at_cmd_pos = False
        in_timeout = False
    return False


def _bounded_communicate(proc: subprocess.Popen[str], timeout: float,
                         cap: int) -> tuple[str, str, bool, int | None]:
    """Read child output into bounded buffers (capped at cap + 1 bytes)."""
    streams = (proc.stdout, proc.stderr)
    buffers = [bytearray(), bytearray()]

    def _reader(index: int, stream: Any) -> None:
        assert stream is not None
        fd = stream.fileno()
        target = buffers[index]
        while True:
            try:
                chunk = os.read(fd, 65_536)
            except OSError:
                break
            if not chunk:
                break
            # Keep draining after the cap so the child never blocks on a full
            # pipe, but retain at most cap + 1 bytes in memory.
            if len(target) <= cap:
                target.extend(chunk[:cap + 1 - len(target)])

    readers = [threading.Thread(target=_reader, args=(i, stream), daemon=True)
               for i, stream in enumerate(streams) if stream is not None]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        exit_code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        exit_code = None
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                break
            try:
                proc.wait(timeout=1.0)
                break
            except subprocess.TimeoutExpired:
                continue
    deadline = time.monotonic() + 2.0
    for reader in readers:
        reader.join(max(0.0, deadline - time.monotonic()))
    for stream in streams:
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    return (buffers[0].decode("utf-8", "replace"),
            buffers[1].decode("utf-8", "replace"), timed_out, exit_code)


class ShellToolsMixin(ToolExecutorState):
    def _shell(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        from . import tools as _tool_runtime
        from .kill_switch import KillSwitchActive, assert_not_killed
        try:
            assert_not_killed("shell")
        except KillSwitchActive as exc:
            return {"error": "kill_switch_active", "tool": "shell",
                    "message": str(exc)}
        raw_command = str(args.get("command") or "")
        command = raw_command
        if not command.strip():
            return {"error": "empty_command"}
        timeout = max(1.0, min(float(args.get("timeout") or 120), 600.0))
        env = sanitized_shell_env()
        env["LASR_RUN_ID"] = self.run_id
        env["LASR_WORKSPACE"] = str(self.workspace)
        broker = getattr(self, "credential_broker", None)
        scoped_env: dict[str, str] = {}
        injected_var_names: list[str] = []
        if broker is not None:
            scoped_env, injected_var_names = broker.env_for_shell_command(raw_command)
            if scoped_env:
                env.update(scoped_env)
        if self.proxy_url:
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                env[key] = self.proxy_url
            env.pop("no_proxy", None)
            env.pop("NO_PROXY", None)
        if self.sandbox_info.get("required") \
                and not self.sandbox_info.get("os_sandbox"):
            return {"error": "sandbox_unavailable", "tool": "shell",
                    "message": ("requested sandbox backend "
                                f"{self.sandbox_info.get('requested')!r} is "
                                "unavailable; refusing to run unsandboxed: "
                                f"{self.sandbox_info.get('reason') or 'unknown reason'}")}
        limits = self.sandbox_limits
        command = limits.shell_prefix() + command
        started = time.monotonic()
        # Own session/process group plus closed stdin. subprocess.run
        # timeout only kills the shell; a child script or interactive
        # binary holding the stdout pipe then blocks communicate forever
        # (Sec-ACE heapie deadlock, 16 Dec 2026). Kill the whole group.
        if self.sandbox_info.get("os_sandbox"):
            spawn_env = env
            if self.sandbox_info.get("backend") == "docker":
                docker_env: dict[str, str] = {
                    "LASR_RUN_ID": self.run_id,
                    "LASR_WORKSPACE": str(self.workspace),
                }
                if scoped_env:
                    docker_env.update(scoped_env)
                if self.proxy_url:
                    for key in ("http_proxy", "https_proxy",
                                "HTTP_PROXY", "HTTPS_PROXY"):
                        docker_env[key] = self.proxy_url
                argv = _tool_runtime.docker_argv(
                    self.workspace, ["/bin/sh", "-c", command],
                    image=str(self.sandbox_info.get("image")
                              or DEFAULT_DOCKER_IMAGE),
                    network="host",
                    env=docker_env,
                    memory_bytes=limits.memory_bytes)
                spawn_env = {**env, **docker_env}
            else:
                needs_net = (
                    bool(self.proxy_url)
                    or _shell_command_needs_net(raw_command)
                )
                argv = _tool_runtime.bwrap_argv(
                    self.workspace, ["/bin/sh", "-c", command],
                    share_net=needs_net)
            proc = subprocess.Popen(
                argv, shell=False, cwd=self.workspace, env=spawn_env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, start_new_session=True)
        else:
            proc = subprocess.Popen(
                command, shell=True, cwd=self.workspace, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, start_new_session=True)
        max_chars = min(MAX_SHELL_CHARS, int(limits.max_output_bytes))
        stdout, stderr, timed_out, exit_code = _bounded_communicate(
            proc, timeout, max_chars)
        if broker is not None:
            stdout = broker.mask_text(stdout)
            stderr = broker.mask_text(stderr)
        else:
            stdout = redact_secrets(stdout)
            stderr = redact_secrets(stderr)
        result: dict[str, Any] = {
            "exit_code": exit_code, "timed_out": timed_out,
            "status": "timeout" if timed_out else "ok",
            "timeout_seconds": timeout,
            "stdout": stdout[:max_chars], "stderr": stderr[:max_chars],
            "stdout_truncated": len(stdout) > max_chars,
            "stderr_truncated": len(stderr) > max_chars,
            "elapsed_seconds": round(time.monotonic() - started, 3),
        }
        if injected_var_names:
            result["broker_injected_vars"] = injected_var_names
        result["evidence_sha256"] = self._put_evidence(
            (f"status={'timeout' if timed_out else 'ok'} "
             f"timeout_seconds={timeout} exit_code={exit_code}\n"
             + stdout + "\n--- stderr ---\n" + stderr).encode(),
            "text/plain", "shell", context)
        return result

    def _confined(self, raw_path: str) -> Path:
        candidate = (self.workspace / raw_path).resolve()
        if candidate != self.workspace.resolve() and self.workspace.resolve() not in candidate.parents:
            raise ValueError(f"path escapes the run workspace: {raw_path}")
        return candidate

    def _never_list_resolved(self, path: Path) -> str | None:
        gate = getattr(self, "gate", None)
        never = (getattr(gate, "never_list", None)
                 if gate is not None else None) or getattr(
                     self, "never_list", None)
        if never is None:
            return None
        violation = never.check_path(str(path), cwd=self.workspace)
        return violation.message if violation is not None else None

    def _read_file(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        path = self._confined(str(args.get("path") or ""))
        blocked = self._never_list_resolved(path)
        if blocked:
            return {"error": "never_list_violation", "message": blocked}
        if not path.is_file():
            return {"error": "not_found", "path": str(args.get("path"))}
        with path.open("rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
        return {"path": str(path.relative_to(self.workspace.resolve())),
                "content": raw[:MAX_FILE_BYTES].decode("utf-8", "replace"),
                "truncated": len(raw) > MAX_FILE_BYTES,
                "evidence_sha256": self._put_evidence(
                    raw[:MAX_FILE_BYTES], "text/plain", "read_file", context)}

    def _write_file(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        content = str(args.get("content") or "")
        if len(content.encode()) > MAX_FILE_BYTES:
            return {"error": "too_large", "max_bytes": MAX_FILE_BYTES}
        path = self._confined(str(args.get("path") or ""))
        blocked = self._never_list_resolved(path)
        if blocked:
            return {"error": "never_list_violation", "message": blocked}
        relative = path.relative_to(self.workspace.resolve()).as_posix()
        lease: dict[str, Any] | None = None
        if self.lease_manager is not None:
            context = context or {}
            owner = str(context.get("worker_id") or context.get("role")
                        or self.lease_owner)
            try:
                lease = self.lease_manager.acquire(
                    relative, owner, self.lease_ttl_seconds)
            except LeaseConflict as exc:
                self.store.append("hunt.lease_conflict", {
                    "run_id": self.run_id, "resource": relative,
                    "owner": owner, "holder": exc.owner,
                    "expires_at": exc.expires_at})
                return {"error": "lease_conflict", "resource": relative,
                        "holder": exc.owner, "expires_at": exc.expires_at,
                        "message": f"resource {relative} is leased by {exc.owner}"}
        try:
            if lease is not None:
                # Fencing check right before the write: the lease may have
                # expired or been re-acquired while this worker was preparing.
                try:
                    self.lease_manager.assert_held(relative, lease["token"])
                except LeaseConflict as exc:
                    self.store.append("hunt.lease_conflict", {
                        "run_id": self.run_id, "resource": relative,
                        "owner": owner, "holder": exc.owner,
                        "expires_at": exc.expires_at,
                        "phase": "pre_write"})
                    return {"error": "lease_conflict", "resource": relative,
                            "holder": exc.owner,
                            "expires_at": exc.expires_at,
                            "message": f"lease lost before write: {exc.owner}"}
            if self.disposable_workspace is not None:
                self.disposable_workspace.write_text(relative, content)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(content)
                    os.replace(tmp_name, path)
                except Exception:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
        finally:
            if lease is not None:
                self.lease_manager.release(relative, lease["token"])
        return {"path": relative, "byte_length": len(content.encode())}
