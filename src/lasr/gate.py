"""Single explainable execution gate for every tool call.

Every tool (including shell and codemode inner calls) passes through
``ExecutionGate.check`` before its handler runs. The gate returns a
tiered verdict (allow, restrict, pause_for_approval, quarantine, deny)
with contributing signals and confidence, and every decision is written
to the append-only event store.
"""
from __future__ import annotations

import ast
import ipaddress
import os
import re
import shlex
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .http_semantics import method_semantics
from .identities import normalize_identity_name
from .knowledge import SourceIndex
from .pacing import HostPacer, ProgramGuidelines
from .policy import _shell_command_method
from .runtime_security import NeverList
from .secret_hygiene import contains_operator_secret
from .taint import TaintTracker
from .tls_fingerprint import normalize_impersonate
from .url_policy import AmbiguousURLError, parse_strict_url, strict_url_allowed

APPROVAL_MODES = ("auto", "ask", "block", "allow", "risk")


def _is_loopback_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _normalize_host(value: str) -> str:
    host = str(value or "").strip().lower()
    if "://" in host:
        host = urlsplit(host).hostname or ""
    else:
        host = host.split("/")[0]
        if host.startswith("["):
            host = host.split("]")[0].lstrip("[")
        elif host.count(":") == 1:
            host = host.split(":")[0]
    return host.rstrip(".")


def scope_is_production(allowed_hosts: tuple[str, ...] | list[str]) -> bool:
    for host in allowed_hosts:
        if host.startswith("*."):
            return True
        if not _is_loopback_host(host):
            return True
    return False


class HostRegistry:
    """Discovered hosts are recorded but never auto-approved.

    Promotion is an explicit operator action with a recorded reason.
    """

    def __init__(self, store: Any, run_id: str | None = None):
        self.store = store
        self.run_id = run_id

    def _events(self, event_type: str) -> list[dict[str, Any]]:
        payloads = [event.payload for event in self.store.events_by_type(event_type)]
        if self.run_id is None:
            return payloads
        return [
            payload for payload in payloads
            if payload.get("run_id") in (None, self.run_id)
        ]

    def discovered_hosts(self) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        for payload in self._events("scope.host_discovered"):
            host = str(payload.get("host") or "")
            if host and host not in found:
                found[host] = payload
        return found

    def approved_hosts(self) -> dict[str, dict[str, Any]]:
        found: dict[str, dict[str, Any]] = {}
        for payload in self._events("scope.host_approved"):
            host = str(payload.get("host") or "")
            if host:
                found[host] = payload
        return found

    def is_approved(self, host: str) -> bool:
        return _normalize_host(host) in self.approved_hosts()

    def record_discovered(self, hosts: list[str] | tuple[str, ...], *, source: str = "tool_result") -> list[str]:
        existing = self.discovered_hosts()
        added: list[str] = []
        for raw in hosts:
            host = _normalize_host(raw)
            if not host or host in existing or host in added:
                continue
            added.append(host)
            self.store.append("scope.host_discovered", {
                "host": host, "source": source, "run_id": self.run_id,
                "approved": False})
        return added

    def approve(self, host: str, reason: str, *, approved_by: str = "operator") -> dict[str, Any]:
        host = _normalize_host(host)
        reason = str(reason or "").strip()
        if not host:
            raise ValueError("host is required")
        if not reason:
            raise ValueError("approval reason is required")
        payload = {"host": host, "reason": reason, "approved_by": approved_by,
                   "run_id": self.run_id, "approved": True}
        self.store.append("scope.host_approved", payload)
        return payload

    def snapshot(self) -> dict[str, Any]:
        approved = self.approved_hosts()
        discovered = self.discovered_hosts()
        return {
            "approved": sorted(approved),
            "discovered": sorted(discovered),
            "pending": sorted(set(discovered) - set(approved)),
            "approvals": approved,
        }


class ScopeView:
    """Scope allowlist plus operator-approved discovered hosts."""

    def __init__(self, scope: Any, registry: HostRegistry):
        self._scope = scope
        self._registry = registry

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return tuple(getattr(self._scope, "allowed_hosts", ()))

    def allows(self, host: str | None) -> bool:
        return bool(self._scope.allows(host) or self._registry.is_approved(host or ""))


@dataclass
class GateDecision:
    tool: str
    risk_level: str
    disposition: str  # allow | restrict | pause_for_approval | quarantine | deny
    signals: list[dict[str, Any]] = field(default_factory=list)
    confidence: float = 1.0
    reason: str = ""
    next_steps: list[str] = field(default_factory=list)
    effective_arguments: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    message: str = ""
    taint_labels: list[dict[str, Any]] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.disposition in {"allow", "restrict"}

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "tool": self.tool, "risk_level": self.risk_level,
            "disposition": self.disposition, "signals": self.signals,
            "confidence": round(float(self.confidence), 3),
            "reason": self.reason, "next_steps": list(self.next_steps),
        }
        if self.taint_labels:
            payload["taint_labels"] = self.taint_labels
        return payload


class ApprovalGate:
    """ask/risk/block/allow approval policy. Timeout always blocks; no approve-all."""

    def __init__(self, *, mode: str, timeout: float, approver: Callable[[dict[str, Any]], Any] | None,
                 store: Any, run_id: str):
        if mode not in APPROVAL_MODES:
            raise ValueError(f"approval mode must be one of {APPROVAL_MODES}")
        if timeout < 0:
            raise ValueError("approval timeout must be >= 0")
        self.mode = mode
        self.timeout = float(timeout)
        self.approver = approver
        self.store = store
        self.run_id = run_id

    def request(self, tool: str, args: dict[str, Any], risk: str,
                context: dict[str, Any], *, force: bool = False) -> tuple[bool, str, str]:
        """Return (allowed, reason, disposition)."""
        if self.mode == "allow" and not force:
            return True, "approval_mode_allow", "allow"
        if self.mode == "block":
            return False, "approval_mode_block", "deny"
        request_payload = {
            "run_id": self.run_id, "request_id": uuid.uuid4().hex[:12],
            "tool": tool, "risk_level": risk,
            "arguments": args, "role": context.get("role"),
            "intent_id": context.get("intent_id"),
            "mode": "roe_required" if force and self.mode == "allow" else self.mode,
            "timeout_seconds": self.timeout,
        }
        self.store.append("gate.approval_requested", request_payload)
        if self.approver is None:
            self.store.append("gate.approval_decision", {
                **request_payload, "approved": False, "approver": "timeout",
                "reason": "no_approver_configured_timeout_blocks"})
            return False, "approval_timeout_blocks", "deny"
        result: dict[str, Any] = {}
        approver = self.approver
        assert approver is not None

        def run() -> None:
            try:
                result["value"] = approver(dict(request_payload))
            except Exception as exc:  # approver errors fail closed
                result["error"] = f"{type(exc).__name__}: {exc}"

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(self.timeout)
        if thread.is_alive():
            self.store.append("gate.approval_decision", {
                **request_payload, "approved": False, "approver": "timeout",
                "reason": "approval_timeout_always_blocks"})
            return False, "approval_timeout_always_blocks", "deny"
        if "error" in result:
            self.store.append("gate.approval_decision", {
                **request_payload, "approved": False, "approver": "error",
                "reason": result["error"]})
            return False, "approver_error_blocks", "deny"
        value = result.get("value")
        approved = bool(value)
        reason = "operator_approved" if approved else "operator_denied"
        self.store.append("gate.approval_decision", {
            **request_payload, "approved": approved,
            "approver": "operator", "reason": reason})
        return approved, reason, "allow" if approved else "deny"


def _args_text_blob(value: Any) -> str:
    """Collect every string value/key in tool arguments for secret checks."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        parts: list[str] = []
        for key, item in value.items():
            parts.append(str(key))
            parts.append(_args_text_blob(item))
        return " ".join(parts)
    if isinstance(value, (list, tuple, set)):
        return " ".join(_args_text_blob(item) for item in value)
    if value is None:
        return ""
    return str(value)


_SHELL_ALLOWED = {
    "echo", "printf", "pwd", "ls", "cat", "head", "tail", "wc", "grep",
    "sort", "uniq", "cut", "tr", "python", "python3", "curl", "wget",
    "sleep", "true", "false", "test", "mkdir", "touch", "cp", "mv", "rm",
    "jq", "date", "sha256sum", "base64", "xxd", "strings", "find",
    "basename", "dirname", "realpath", "stat", "file", "cd",
}
_SHELL_NETWORK_INDICATORS = re.compile(
    r"https?://|\b(?:urllib|requests|httpx|socket|http\.client|curl|wget|"
    r"nc|netcat|ssh|scp|ping|dig|nslookup|telnet)\b", re.I)
_CURL_DANGEROUS = {"-K", "--config", "-x", "--proxy", "--proxy1.0",
                   "--noproxy", "--resolve", "--connect-to",
                   "--unix-socket", "--abstract-unix-socket",
                   "--interface", "--socks4", "--socks5",
                   "--socks5-hostname", "--socks4a", "-L", "--location",
                   "--location-trusted", "--follow", "--next", "-:",
                   "-n", "--netrc", "--netrc-optional", "--netrc-file",
                   "--url-query", "--doh-url",
                   "--doh-insecure", "--preproxy", "--haproxy-protocol",
                   "--request-target", "--proto", "--proto-redir"}
_WGET_DANGEROUS = {"-e", "--execute", "--config", "-i", "--input-file",
                   "--no-proxy", "--max-redirect", "--load-cookies",
                   "--post-file", "--body-file", "-r", "--recursive",
                   "-m", "--mirror", "-p", "--page-requisites",
                   "-H", "--span-hosts", "-D", "--domains",
                   "-I", "--include-directories", "-X", "--exclude-directories",
                   "-l", "--level", "--no-parent", "-B", "--base",
                   "--follow-tags", "--save-cookies", "--user", "--password",
                   "--http-user", "--http-password", "--proxy-user",
                   "--proxy-password", "--http-proxy", "--https-proxy",
                   "--ftp-proxy", "--netrc", "--netrc-file",
                   "--dns-cache-preload"}
_CURL_VALUE_SHORT = set("odAHbcueXmwTFrYy")
_CURL_VALUE_LONG = {
    "--output", "--data", "--data-raw", "--data-binary", "--data-urlencode",
    "--user-agent", "--cookie", "--cookie-jar", "--user", "--referer",
    "--request", "--max-time", "--connect-timeout", "--write-out",
    "--upload-file", "--form", "--range", "--retry", "--retry-delay",
    "--retry-max-time", "--limit-rate", "--speed-limit", "--speed-time",
    "--cert", "--key", "--cacert", "--capath", "--ciphers", "--output-dir",
    "--dump-header", "--trace", "--trace-ascii", "--stderr", "--proxy-user",
    "--interface", "--dns-servers",
}
_WGET_VALUE_SHORT = set("OoUtTPaARlDwQBIX")
_WGET_VALUE_LONG = {
    "--output-document", "--output-file", "--user-agent", "--tries",
    "--timeout", "--directory-prefix", "--post-data", "--post-file",
    "--body-data", "--body-file", "--header", "--referer", "--base",
    "--level", "--accept", "--reject", "--domains",
    "--include-directories", "--exclude-directories", "--wait", "--quota",
    "--read-timeout", "--connect-timeout", "--waitretry",
    "--save-cookies", "--user", "--password", "--http-user",
    "--http-password", "--proxy-user", "--proxy-password",
}
_WGET_LONG_OPTIONS = frozenset(
    {option for option in _WGET_DANGEROUS if option.startswith("--")}
    | _WGET_VALUE_LONG
    | {"--header"}
)

def _canonical_wget_long_option(flag: str) -> str:
    """Expand unambiguous GNU getopt_long prefixes before safety checks."""
    if not flag.startswith("--") or flag in _WGET_LONG_OPTIONS:
        return flag
    matches = sorted(
        option for option in _WGET_LONG_OPTIONS if option.startswith(flag)
    )
    if len(matches) == 1:
        return matches[0]
    return flag

def _python_heredoc_has_network_indicator(command: str) -> bool:
    lines = command.splitlines()
    # `cat <<EOF | python3` feeds python from a non-python header. Treat any
    # python invocation in the command as the consumer of every heredoc body.
    python_invoked = bool(re.search(
        r"(?:^|[;&|(\s])(?:[^\s]*/)?python3?\b", command))
    index = 0
    while index < len(lines):
        line = lines[index]
        found = _find_heredoc(line)
        if found is None:
            index += 1
            continue
        end, delimiter, strip_tabs = found
        header = line[:line.find("<<")]
        is_python = python_invoked or bool(re.search(
            r"(?:^|[;&|]\s*|\s)(?:[^\s]*/)?python3?\b", header))
        index += 1
        body_lines: list[str] = []
        while index < len(lines):
            candidate = lines[index].rstrip("\r\n")
            if strip_tabs:
                candidate = candidate.lstrip("\t")
            index += 1
            if candidate == delimiter:
                break
            body_lines.append(candidate)
        if is_python and _python_source_has_network("\n".join(body_lines)):
            return True
    return False


_PY_NETWORK_MODULES = frozenset({
    "socket", "ssl", "urllib", "urllib2", "urllib3", "http", "httplib",
    "requests", "httpx", "aiohttp", "websockets", "ftplib", "smtplib",
    "poplib", "imaplib", "telnetlib", "xmlrpc", "webbrowser", "paramiko",
    "dns", "asyncio", "importlib", "pty", "ctypes", "cffi",
})
_PY_DANGEROUS_ATTRS = frozenset({
    "urlopen", "urlretrieve", "create_connection", "getaddrinfo", "socketpair",
    "import_module", "system", "popen", "execv", "execve", "execl", "execle",
    "execlp", "execlpe", "execvp", "execvpe", "spawnv", "spawnve", "spawnl",
    "spawnle", "spawnlp", "spawnlpe", "spawnvp", "spawnvpe", "posix_spawn",
    "posix_spawnp", "fork", "forkpty",
})
_SUBPROCESS_EXEC_FUNCS = frozenset({
    "Popen", "run", "call", "check_call", "check_output",
})
_SUBPROCESS_SAFE_ATTRS = frozenset({
    "PIPE", "STDOUT", "DEVNULL", "TimeoutExpired",
    "CalledProcessError", "CompletedProcess",
})
_SAFE_SUBPROCESS_BINS = frozenset({
    "sleep", "echo", "printf", "pwd", "ls", "cat", "head", "tail", "wc",
    "grep", "uniq", "cut", "tr", "true", "false", "test", "jq", "date",
    "sha256sum", "base64", "xxd", "strings", "basename", "dirname",
    "realpath", "stat", "file",
})


def _is_safe_subprocess_call(node: ast.Call) -> bool:
    """Allow subprocess only for constant argv invoking a safe local binary."""
    args_node: ast.AST | None = node.args[0] if node.args else None
    for kw in node.keywords:
        if kw.arg is None:
            return False
        if kw.arg == "executable":
            return False
        if kw.arg == "shell":
            if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                return False
        elif kw.arg == "args":
            args_node = kw.value
    if not isinstance(args_node, (ast.List, ast.Tuple)) or not args_node.elts:
        return False
    argv: list[str] = []
    for element in args_node.elts:
        text = _const_str(element)
        if text is None or _SHELL_NETWORK_INDICATORS.search(text):
            return False
        argv.append(text)
    return argv[0] in _SAFE_SUBPROCESS_BINS


def _const_str(node: Any) -> str | None:
    """Fold literal string expressions (concatenation/f-strings) for checks."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _const_str(node.left)
        right = _const_str(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            part = _const_str(value)
            if part is None:
                return None
            parts.append(part)
        return "".join(parts)
    return None


def _python_source_has_network(source: str, *, base_dir: Path | None = None,
                               depth: int = 0) -> bool:
    """Detect network use in Python source, including concatenated literals,
    dynamic imports and local imported modules."""
    if not source:
        return False
    if _SHELL_NETWORK_INDICATORS.search(source):
        return True
    try:
        tree = ast.parse(source)
    except SyntaxError:
        # Quote-concatenation evasion (e.g. ``'so'+'cket'``) is not valid
        # Python for the AST parser. Normalize it before giving up: dropping
        # the quote and ``+`` characters exposes the same effective module
        # name (``import socket``) the shell will execute.
        normalized = re.sub(r"""['"\\]+""", "", source)
        normalized = re.sub(r"\s*\+\s*", "", normalized)
        return bool(_SHELL_NETWORK_INDICATORS.search(normalized))
    local_modules: set[str] = set()
    subproc_mods: set[str] = set()
    subproc_funcs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0].lower()
                if root in _PY_NETWORK_MODULES:
                    return True
                if root == "subprocess":
                    subproc_mods.add(alias.asname or alias.name)
                    continue
                local_modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            root = module.split(".")[0].lower()
            if root in _PY_NETWORK_MODULES:
                return True
            if root == "subprocess":
                for alias in node.names:
                    if alias.name == "*":
                        return True
                    if alias.name in _SUBPROCESS_EXEC_FUNCS:
                        subproc_funcs.add(alias.asname or alias.name)
                    elif alias.name not in _SUBPROCESS_SAFE_ATTRS:
                        return True
                continue
            if module and not node.level:
                local_modules.add(module)
            for alias in node.names:
                if alias.name.lower() in _PY_NETWORK_MODULES:
                    return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "__import__":
                if not node.args:
                    continue
                name = _const_str(node.args[0])
                if name is None:
                    return True
                imp_root = name.split(".")[0].lower()
                if imp_root in _PY_NETWORK_MODULES or imp_root == "subprocess":
                    return True
            elif isinstance(func, ast.Attribute):
                is_subproc_popen = (
                    func.attr == "Popen"
                    and isinstance(func.value, ast.Name)
                    and func.value.id in subproc_mods
                )
                if not is_subproc_popen and func.attr.lower() in _PY_DANGEROUS_ATTRS:
                    return True
        elif isinstance(node, (ast.BinOp, ast.JoinedStr)):
            folded = _const_str(node)
            if folded and _SHELL_NETWORK_INDICATORS.search(folded):
                return True
    if subproc_mods or subproc_funcs:
        validated_call_funcs: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in {
                    "getattr", "globals", "locals", "vars", "eval", "exec",
                }:
                    return True
                if (isinstance(func, ast.Attribute)
                        and isinstance(func.value, ast.Name)
                        and func.value.id in subproc_mods):
                    if func.attr not in _SUBPROCESS_EXEC_FUNCS:
                        return True
                    if not _is_safe_subprocess_call(node):
                        return True
                    validated_call_funcs.add(id(func))
                elif isinstance(func, ast.Name) and func.id in subproc_funcs:
                    if not _is_safe_subprocess_call(node):
                        return True
                    validated_call_funcs.add(id(func))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id in subproc_mods):
                if (id(node) not in validated_call_funcs
                        and node.attr not in _SUBPROCESS_SAFE_ATTRS):
                    return True
            elif (isinstance(node, ast.Name)
                  and node.id in subproc_funcs
                  and isinstance(node.ctx, ast.Load)
                  and id(node) not in validated_call_funcs):
                return True
    if base_dir is not None and depth < 3:
        for module in sorted(local_modules):
            parts = [part for part in module.split(".") if part]
            if not parts:
                continue
            candidates = [
                base_dir.joinpath(*parts).with_suffix(".py"),
                base_dir.joinpath(*parts, "__init__.py"),
            ]
            for candidate in candidates:
                try:
                    if not candidate.is_file():
                        continue
                    text = candidate.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                if _python_source_has_network(text, base_dir=candidate.parent,
                                              depth=depth + 1):
                    return True
    return False


def _find_heredoc(line: str) -> tuple[int, str, bool] | None:
    """Locate an unquoted heredoc operator on one shell line."""
    quote = ""
    escaped = False
    index = 0
    length = len(line)
    while index < length:
        ch = line[index]
        if escaped:
            escaped = False
            index += 1
            continue
        if quote == "'":
            if ch == "'":
                quote = ""
            index += 1
            continue
        if quote == '"':
            if ch == "\\":
                escaped = True
            elif ch == '"':
                quote = ""
            index += 1
            continue
        if ch in {"'", '"'}:
            quote = ch
            index += 1
            continue
        if ch == "\\":
            escaped = True
            index += 1
            continue
        if ch == "<" and line.startswith("<<", index) and not line.startswith("<<<", index):
            cursor = index + 2
            strip_tabs = False
            if cursor < length and line[cursor] == "-":
                strip_tabs = True
                cursor += 1
            while cursor < length and line[cursor] in " \t":
                cursor += 1
            if cursor < length and line[cursor] in {"'", '"'}:
                quote_ch = line[cursor]
                end = line.find(quote_ch, cursor + 1)
                if end == -1:
                    return None
                delimiter = line[cursor + 1:end]
                if delimiter and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", delimiter):
                    return end + 1, delimiter, strip_tabs
            else:
                match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", line[cursor:])
                if match:
                    return cursor + match.end(), match.group(0), strip_tabs
        index += 1
    return None


@dataclass
class ShellPolicyResult:
    ok: bool
    command: str = ""
    reason: str = ""
    signals: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    urls: list[str] = field(default_factory=list)


def _shell_python_script_has_network(command: str, workspace: Any) -> bool:
    """Scan workspace python scripts invoked by shell before allowing them."""
    if workspace is None:
        return False
    root = Path(workspace)
    try:
        root_resolved = root.resolve()
    except OSError:
        return False
    try:
        lexer = shlex.shlex(_strip_heredoc_bodies(command).strip(), posix=True,
                            punctuation_chars=";&|\n\r")
        lexer.whitespace = " \t"
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return False
    segments: list[list[str]] = [[]]
    for token in tokens:
        if token and all(c in ";&|\n\r" for c in token):
            if segments[-1]:
                segments.append([])
        else:
            segments[-1].append(token)
    for segment in segments:
        words = list(segment)
        while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*", words[0]):
            words.pop(0)
        if not words or words[0] not in {"python", "python3"}:
            continue
        args = words[1:]
        position = 0
        while position < len(args):
            word = args[position]
            if word == "-c" and position + 1 < len(args):
                if _python_source_has_network(args[position + 1], base_dir=root):
                    return True
                position += 2
                continue
            if word.startswith("-c") and len(word) > 2:
                if _python_source_has_network(word[2:], base_dir=root):
                    return True
                position += 1
                continue
            if word.startswith("-") or word in {"-", ""}:
                position += 1
                continue
            candidate = Path(word)
            if not candidate.is_absolute():
                candidate = root / candidate
            try:
                resolved = candidate.resolve()
                resolved.relative_to(root_resolved)
            except (OSError, ValueError):
                position += 1
                continue
            if resolved.is_file():
                try:
                    text = resolved.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    position += 1
                    continue
                if _python_source_has_network(text, base_dir=resolved.parent):
                    return True
            position += 1
    return False


def _strip_heredoc_bodies(command: str) -> str:
    """Remove heredoc bodies before shlex so quotes in data do not break parsing."""
    lines = command.splitlines(keepends=True)
    kept: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        kept.append(line)
        found = _find_heredoc(line)
        if found is None:
            index += 1
            continue
        _end, delimiter, strip_tabs = found
        index += 1
        while index < len(lines):
            candidate = lines[index].rstrip("\r\n")
            if strip_tabs:
                candidate = candidate.lstrip("\t")
            index += 1
            if candidate == delimiter:
                break
    return "".join(kept)


def _merge_redirection_tokens(tokens: list[str]) -> list[str]:
    """Keep shell redirections such as 2>&1 and &> as single tokens."""
    merged: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "&" and index + 1 < len(tokens) \
                and tokens[index + 1] in {">", ">>", ">|", "<", "<<"}:
            merged.append("&" + tokens[index + 1])
            index += 2
            continue
        if (token in {">", ">>", ">|", "<", "<<"} or token.endswith((">", "<"))) \
                and index + 2 < len(tokens) and tokens[index + 1] == "&" \
                and re.fullmatch(r"\d+|-", tokens[index + 2]):
            merged.append(token + "&" + tokens[index + 2])
            index += 3
            continue
        merged.append(token)
        index += 1
    return merged


class ShellPolicy:
    """Restrict shell to verifiable commands; enforce scope and header on curl/wget."""

    def validate(self, command: str, scope: Any, identify: tuple[str, str],
                 extra_headers: dict[str, str] | None = None) -> ShellPolicyResult:
        if not isinstance(command, str) or not command.strip():
            return ShellPolicyResult(False, error="empty_command", reason="empty_command")
        if "$(" in command or "`" in command:
            return ShellPolicyResult(
                False, reason="shell_command_substitution_not_verifiable",
                error="shell_command_substitution_not_verifiable")
        if "<(" in command or ">(" in command:
            return ShellPolicyResult(
                False, reason="shell_process_substitution_not_verifiable",
                error="shell_process_substitution_not_verifiable")
        if _python_heredoc_has_network_indicator(command):
            return ShellPolicyResult(
                False, reason="shell_network_requires_http_request",
                error="python network access in shell is not verifiable; "
                      "use http_request or curl")
        try:
            lexer = shlex.shlex(_strip_heredoc_bodies(command).strip(), posix=True,
                                punctuation_chars=";&|\n\r")
            lexer.whitespace = " \t"
            lexer.whitespace_split = True
            lexer.commenters = ""
            tokens = _merge_redirection_tokens(list(lexer))
        except ValueError as exc:
            return ShellPolicyResult(False, reason=f"shell_parse_error: {exc}",
                                     error=f"shell_parse_error: {exc}")
        segments: list[list[str]] = [[]]
        separators: list[str] = []
        for token in tokens:
            if token and all(c in ";&|\n\r" for c in token):
                if all(c in "\n\r" for c in token):
                    if not segments[-1]:
                        continue
                    separators.append("\n")
                    segments.append([])
                    continue
                separators.append(token)
                segments.append([])
            else:
                segments[-1].append(token)
        if len(segments) > 1 and not segments[-1]:
            segments.pop()
            separators.pop()
        if any(not segment for segment in segments):
            return ShellPolicyResult(False, reason="shell_empty_segment",
                                     error="shell_empty_segment")
        for position, token in enumerate(tokens):
            if "/dev/tcp/" in token or "/dev/udp/" in token:
                context = " ".join(tokens[max(0, position - 2):position + 2])
                if re.search(r"[<>]|\bexec\b", context):
                    return ShellPolicyResult(
                        False, reason="shell_dev_tcp_not_verifiable",
                        error="shell_dev_tcp_not_verifiable")
        signals: list[dict[str, Any]] = [
            {"signal": "shell_policy_restricted", "weight": 0.4,
             "detail": "shell restricted to verifiable commands"}]
        rewritten_segments: list[list[str]] = []
        rewritten_network = False
        extracted_urls: list[str] = []
        for segment in segments:
            raw_executable = segment[0]
            if "/" in raw_executable or "\\" in raw_executable:
                return ShellPolicyResult(
                    False, reason=f"shell_command_not_verifiable: {raw_executable}",
                    error=f"shell_command_not_verifiable: {raw_executable}; "
                          "use a bare allowlisted command name")
            executable = raw_executable
            if executable not in _SHELL_ALLOWED:
                return ShellPolicyResult(
                    False, reason=f"shell_command_not_verifiable: {executable}",
                    error=f"shell_command_not_verifiable: {executable}; "
                          "use http_request for network work")
            args = list(segment[1:])
            if executable == "find" and any(a in {"-exec", "-execdir", "-ok", "-okdir"} for a in args):
                return ShellPolicyResult(False, reason="shell_find_exec_not_verifiable",
                                         error="shell_find_exec_not_verifiable")
            if executable == "sort" and any(
                    a == "--compress-program"
                    or a.startswith("--compress-program=") for a in args):
                return ShellPolicyResult(
                    False, reason="shell_sort_compress_program_not_verifiable",
                    error="sort --compress-program executes arbitrary programs; blocked")
            if executable in {"python", "python3"}:
                joined = " ".join(segment)
                if _SHELL_NETWORK_INDICATORS.search(joined):
                    return ShellPolicyResult(
                        False, reason="shell_network_requires_http_request",
                        error="python network access in shell is not verifiable; "
                              "use http_request or curl")
                for position, arg in enumerate(args):
                    code = ""
                    if arg == "-c" and position + 1 < len(args):
                        code = args[position + 1]
                    elif arg.startswith("-c") and len(arg) > 2:
                        code = arg[2:]
                    if code and _python_source_has_network(code):
                        return ShellPolicyResult(
                            False, reason="shell_network_requires_http_request",
                            error="python network access in shell is not verifiable; "
                                  "use http_request or curl")
                    module = ""
                    if arg == "-m" and position + 1 < len(args):
                        module = args[position + 1]
                    elif arg.startswith("-m") and len(arg) > 2:
                        module = arg[2:]
                    if module and (module.split(".")[0].lower()
                                    in _PY_NETWORK_MODULES):
                        return ShellPolicyResult(
                            False, reason="shell_network_requires_http_request",
                            error="python network access in shell is not verifiable; "
                                  "use http_request or curl")
            if executable in {"curl", "wget"}:
                checked, rewritten, reason, error, seg_urls = self._rewrite_network_command(
                    executable, args, scope, identify, extra_headers=extra_headers)
                if not checked:
                    return ShellPolicyResult(False, reason=reason, error=error)
                extracted_urls.extend(seg_urls)
                segment = [segment[0], *rewritten]
                rewritten_network = True
                signals.append({"signal": "identify_header_injected", "weight": 0.5,
                                "detail": f"{executable} rewritten with operator header"})
                signals.append({"signal": "urls_in_scope", "weight": 0.5,
                                "detail": "all shell URLs passed strict scope check"})
            rewritten_segments.append(segment)
        if not rewritten_network:
            return ShellPolicyResult(True, command=command, signals=signals,
                                     urls=extracted_urls)
        rebuilt: list[str] = []
        for index, segment in enumerate(rewritten_segments):
            rebuilt.append(shlex.join(segment))
            if index < len(separators):
                rebuilt.append(separators[index])
        return ShellPolicyResult(True, command=" ".join(rebuilt), signals=signals,
                                 urls=extracted_urls)

    def _rewrite_network_command(self, executable: str, args: list[str], scope: Any,
                                 identify: tuple[str, str],
                                 extra_headers: dict[str, str] | None = None
                                 ) -> tuple[bool, list[str], str, str, list[str]]:
        urls: list[str] = []
        cleaned: list[str] = []
        protected_headers: dict[str, str] = {}
        for h_name, h_val in (extra_headers or {}).items():
            if str(h_name).strip() and str(h_val).strip():
                protected_headers[str(h_name).strip()] = str(h_val).strip()
        protected_headers[identify[0]] = identify[1]
        protected_lower = {k.lower() for k in protected_headers}
        index = 0

        def _is_protected_header_arg(val: str) -> bool:
            stripped = val.strip().lower()
            for name in protected_lower:
                if stripped == name:
                    return True
                if stripped.startswith(name):
                    rest = stripped[len(name):].lstrip()
                    if rest.startswith((":", ";")):
                        return True
            return False

        def _header_value_safe(val: str) -> bool:
            if any(ord(c) < 32 or ord(c) == 127 for c in val):
                return False
            if executable == "curl" and val.lstrip().startswith("@"):
                return False
            return True

        def bad_flag(flag: str) -> tuple[bool, list[str], str, str, list[str]]:
            return (False, args, f"{executable}_flag_not_verifiable: {flag}",
                    f"{executable} flag {flag} can bypass scope; remove it", [])

        while index < len(args):
            token = args[index]
            if executable == "curl":
                if token in _CURL_DANGEROUS:
                    return bad_flag(token)
                if token.startswith("--"):
                    flag, has_eq, value = token.partition("=")
                    if flag in _CURL_DANGEROUS:
                        return bad_flag(flag)
                    if flag == "--url":
                        if has_eq:
                            urls.append(value)
                            cleaned.append(token)
                            index += 1
                        elif index + 1 < len(args):
                            urls.append(args[index + 1])
                            cleaned.extend(args[index:index + 2])
                            index += 2
                        else:
                            return False, args, "curl_missing_url_value", \
                                "curl --url requires a URL", []
                        continue
                    if flag == "--header":
                        if has_eq:
                            if not _header_value_safe(value):
                                return bad_flag("--header")
                            if _is_protected_header_arg(value):
                                index += 1
                                continue
                            cleaned.append(token)
                            index += 1
                            continue
                        if index + 1 < len(args) and not _header_value_safe(args[index + 1]):
                            return bad_flag("--header")
                        if index + 1 < len(args) and _is_protected_header_arg(args[index + 1]):
                            index += 2
                            continue
                        if index + 1 < len(args):
                            cleaned.extend(args[index:index + 2])
                            index += 2
                            continue
                        cleaned.append(token)
                        index += 1
                        continue
                    if has_eq:
                        cleaned.append(token)
                        index += 1
                        continue
                    if flag in _CURL_VALUE_LONG and index + 1 < len(args):
                        cleaned.extend(args[index:index + 2])
                        index += 2
                        continue
                    cleaned.append(token)
                    index += 1
                    continue
                if token.startswith("-") and len(token) > 1:
                    if token.startswith("--"):
                        cleaned.append(token)
                        index += 1
                        continue
                    pos = 1
                    out: list[str] = ["-"]
                    keep_next = False
                    drop_next = False
                    while pos < len(token):
                        ch = token[pos]
                        if ch in {"K", "L", "x", ":", "n"}:
                            return bad_flag("-" + ch)
                        if ch in _CURL_VALUE_SHORT:
                            rest = token[pos + 1:]
                            if ch == "H":
                                if rest:
                                    if not _header_value_safe(rest):
                                        return bad_flag("-H")
                                    if not _is_protected_header_arg(rest):
                                        out.append("H")
                                        out.append(rest)
                                elif index + 1 < len(args) and \
                                        not _header_value_safe(args[index + 1]):
                                    return bad_flag("-H")
                                elif index + 1 < len(args) and \
                                        _is_protected_header_arg(args[index + 1]):
                                    drop_next = True
                                else:
                                    out.append("H")
                                    keep_next = True
                                pos = len(token)
                                break
                            if rest:
                                out.append(ch)
                                out.append(rest)
                            else:
                                out.append(ch)
                                keep_next = True
                            pos = len(token)
                            break
                        out.append(ch)
                        pos += 1
                    new_token = "".join(out)
                    if new_token != "-":
                        cleaned.append(new_token)
                    if keep_next:
                        if index + 1 < len(args):
                            cleaned.append(args[index + 1])
                        index += 2
                        continue
                    if drop_next:
                        index += 2
                        continue
                    index += 1
                    continue
                if not token.startswith("-"):
                    urls.append(token)
                    cleaned.append(token)
                    index += 1
                    continue
                cleaned.append(token)
                index += 1
                continue

            # wget path
            if token.startswith("--"):
                flag, has_eq, value = token.partition("=")
                flag = _canonical_wget_long_option(flag)
                if flag in _WGET_DANGEROUS:
                    if flag == "--execute":
                        return False, args, "wget_execute_not_verifiable", \
                            "wget --execute can add arbitrary headers; remove it", []
                    return bad_flag(flag)
                if flag == "--header":
                    if has_eq:
                        if not _header_value_safe(value):
                            return bad_flag("--header")
                        if _is_protected_header_arg(value):
                            index += 1
                            continue
                        cleaned.append(token)
                        index += 1
                        continue
                    if index + 1 < len(args) and not _header_value_safe(args[index + 1]):
                        return bad_flag("--header")
                    if index + 1 < len(args) and _is_protected_header_arg(args[index + 1]):
                        index += 2
                        continue
                    if index + 1 < len(args):
                        cleaned.extend(args[index:index + 2])
                        index += 2
                        continue
                    cleaned.append(token)
                    index += 1
                    continue
                if has_eq:
                    cleaned.append(token)
                    index += 1
                    continue
                if flag in _WGET_VALUE_LONG and index + 1 < len(args):
                    cleaned.extend(args[index:index + 2])
                    index += 2
                    continue
                cleaned.append(token)
                index += 1
                continue
            if token.startswith("-") and len(token) > 1:
                short_token = token[1:]
                consume_next = False
                for position, ch in enumerate(short_token):
                    if ch == "e":
                        return False, args, "wget_execute_not_verifiable", \
                            "wget --execute can add arbitrary headers; remove it", []
                    if ch == "i":
                        return bad_flag("-i")
                    if ("-" + ch) in _WGET_DANGEROUS:
                        return bad_flag("-" + ch)
                    if ch in _WGET_VALUE_SHORT:
                        if position == len(short_token) - 1 and index + 1 < len(args):
                            consume_next = True
                        break
                if consume_next:
                    cleaned.extend(args[index:index + 2])
                    index += 2
                    continue
                cleaned.append(token)
                index += 1
                continue
            urls.append(token)
            cleaned.append(token)
            index += 1

        for url in urls:
            if "://" in url and not url.startswith(("http://", "https://")):
                return False, args, "shell_non_http_url", \
                    f"shell URL must be http(s): {url}", []
            if not url.startswith(("http://", "https://")):
                return False, args, "shell_url_missing_scheme", \
                    f"shell URL must include an explicit http(s) scheme: {url}", []
            ok, reason, parsed = strict_url_allowed(scope, url)
            if not ok:
                if reason.startswith("ambiguous_url"):
                    return False, args, reason, f"ambiguous shell URL: {url} ({reason})", []
                return False, args, "out_of_scope", \
                    f"shell URL host is outside the hunt scope allowlist: {url}", []
        if executable == "curl":
            prefix: list[str] = ["-q"]
            for h_name, h_val in protected_headers.items():
                prefix.extend(["-H", f"{h_name}: {h_val}"])
            cleaned = [*prefix, *cleaned]
        else:
            prefix = ["--no-config"]
            prefix.extend(f"--header={h_name}: {h_val}"
                          for h_name, h_val in protected_headers.items())
            prefix.append("--max-redirect=0")
            cleaned = [*prefix, *cleaned]
        return True, cleaned, "", "", urls


class ExecutionGate:
    def __init__(self, *, store: Any, run_id: str, scope: Any,
                 identify: tuple[str, str], workspace: Path,
                 extra_headers: dict[str, str] | None = None,
                 approval_mode: str = "auto", approval_timeout: float = 30.0,
                 approver: Callable[[dict[str, Any]], Any] | None = None,
                 kill_switch_path: str | Path | None = None,
                 host_registry: HostRegistry | None = None,
                 shell_policy: ShellPolicy | None = None,
                 never_list: NeverList | None = None,
                 taint: TaintTracker | None = None,
                 source_index: SourceIndex | None = None,
                 identities: Any = None,
                 policy: Any = None,
                 roe: Any = None,
                 pacer: HostPacer | None = None,
                 guidelines: ProgramGuidelines | None = None):
        if approval_mode not in APPROVAL_MODES:
            raise ValueError(f"approval mode must be one of {APPROVAL_MODES}")
        self.store = store
        self.run_id = run_id
        self.scope = scope
        self.identify = identify
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        self.workspace = Path(workspace)
        self.host_registry = host_registry or HostRegistry(store, run_id)
        self.shell_policy = shell_policy or ShellPolicy()
        self.never_list = never_list or NeverList.default()
        self.taint = taint or TaintTracker(store, run_id)
        self.source_index = source_index
        self.identities = identities
        self.policy = policy
        self.roe = roe
        self.pacer = pacer or HostPacer(
            guidelines or ProgramGuidelines.default(),
            store=store, run_id=run_id)
        self.kill_switch_path = Path(kill_switch_path) if kill_switch_path else None
        production = scope_is_production(getattr(scope, "allowed_hosts", ()))
        if approval_mode == "allow" and production:
            raise ValueError(
                "production target rejects approval mode 'allow'; use ask, risk, or block")
        if approval_mode == "auto":
            approval_mode = "ask" if production else "allow"
        self.approval_mode = approval_mode
        self.approval = ApprovalGate(mode=approval_mode, timeout=approval_timeout,
                                     approver=approver, store=store, run_id=run_id)

    @property
    def kill_switch_tripped(self) -> bool:
        return bool(self.kill_switch_path and self.kill_switch_path.exists())

    def trip_kill_switch(self) -> Path | None:
        if self.kill_switch_path is None:
            return None
        self.kill_switch_path.parent.mkdir(parents=True, exist_ok=True)
        self.kill_switch_path.write_text("tripped\n", encoding="utf-8")
        try:
            self.kill_switch_path.chmod(0o600)
        except OSError:
            pass
        self.store.append("gate.kill_switch", {
            "run_id": self.run_id, "path": str(self.kill_switch_path),
            "tripped": True})
        return self.kill_switch_path

    def _paused_denial(self, tool: str, risk: str, signals: list[dict[str, Any]],
                       effective: dict[str, Any], host: str,
                       active_taint: list[dict[str, Any]]) -> GateDecision | None:
        info = self.pacer.paused(host)
        if info is None:
            return None
        signals.append({
            "signal": "host_paused", "weight": 0.9,
            "detail": f"host {host} paused after repeated blocks",
            "retry_after_seconds": info["retry_after_seconds"],
            "consecutive_blocks": info["consecutive_blocks"]})
        return GateDecision(
            tool, risk, "deny", signals, 1.0, "host_paused",
            ["wait for the pause to expire or work on another host"],
            effective, error="host_paused",
            message=(f"host {host} is paused after repeated blocks; "
                     f"retry in {info['retry_after_seconds']}s"),
            taint_labels=active_taint)

    @staticmethod
    def _shell_read_only(command: str) -> bool:
        command = str(command or "").strip()
        if not command:
            return False
        if re.search(r"(^|[^<])>>?(?![&])|`|\$\(", command):
            return False
        if re.search(r"\b(tee|rm|rmdir|mv|cp|ln|touch|mkdir|chmod|chown|"
                     r"truncate|dd|install|patch|tar|unzip|gunzip|gzip)\b",
                     command):
            return False
        if re.search(r"\bsed\s+(?:-[A-Za-z]*i|--in-place)", command):
            return False
        if re.search(r"\bsort\b[^|;&]*\s(?:-o|-T)\b|"
                     r"\bsort\b[^|;&]*--(?:output|compress-program|files0-from)\b",
                     command):
            return False
        if re.search(r"\bfind\b[^|;&]*\s-(?:fprint|fprint0|fprintf|fls)\b",
                     command):
            return False
        if re.search(r"\bxxd\b[^|;&]*\s-r\b", command):
            return False
        if re.search(r"\bawk\b[^|;&]*\b(?:system|getline)\b", command):
            return False
        if re.search(r"\bfind\b[^|;&]*\s-(?:exec|delete|execdir|ok)\b",
                     command):
            return False
        safe_heads = {"cat", "head", "tail", "less", "more", "grep", "rg",
                      "wc", "ls", "stat", "file", "find", "jq", "readlink",
                      "sha256sum", "md5sum", "echo", "printf", "pwd", "which",
                      "command", "cut", "tr", "xxd",
                      "hexdump", "base64", "nl", "column", "sed", "awk",
                      "true", "false"}
        try:
            segments = re.split(r"\s*(?:&&|\|\||;|\||\n|\r)\s*", command)
        except re.error:
            return False
        for segment in segments:
            words = segment.strip().split()
            while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=.*", words[0]):
                words.pop(0)
            if not words:
                continue
            head = os.path.basename(words[0])
            if head not in safe_heads:
                return False
        return True

    def _risk_requires_approval(self, tool: str, args: dict[str, Any],
                                risk: str) -> bool:
        """Risk-tiered approval: read-only in-scope calls auto-approve.

        Only state-changing HTTP, shell writes, credential use, browser
        interaction, or potentially mutating code execution ask the operator.
        """
        if tool in {"inspect_evidence", "search_trace", "trace_search",
                    "recon_surface", "search_packs", "read_pack",
                    "list_playbooks", "read_file", "list_scripts",
                    "record_finding", "abstain", "add_note", "add_hint",
                    "add_reason", "oob_poll", "fetch_source",
                    "payload_lookup", "compose_payload",
                    "research_search", "research_scrape"}:
            return False
        if tool in {"http_request", "http_burst"}:
            method = str(args.get("method") or "GET").upper()
            identity = str(args.get("identity") or "").strip().lower()
            return method not in {"GET", "HEAD", "OPTIONS"} \
                or identity not in {"", "anonymous"}
        if tool == "shell":
            return not self._shell_read_only(str(args.get("command") or ""))
        if tool == "browser":
            action = str(args.get("action") or "").strip().lower()
            return action in {"click", "fill", "press", "select", "upload",
                              "type", "drag", "eval", "evaluate", "solve"}
        if tool in {"write_file", "save_script", "run_script", "execute_code",
                    "identity_diff", "auth_diff", "run_playbook",
                    "credential_status", "inbox_alias",
                    "inbox_find_verification", "inbox_triager_updates",
                    "oob_issue"}:
            return True
        return risk in {"medium", "high"}

    def _risk(self, tool: str, args: dict[str, Any]) -> str:
        if tool == "shell":
            return "high"
        if tool in {"execute_code", "run_script"}:
            return "medium"
        if tool in {"ffuf", "sqlmap", "mcp_call"}:
            return "high"
        if tool in {"write_file", "save_script"}:
            return "medium"
        if tool in {"http_request", "fetch_source", "identity_diff",
                    "auth_diff", "http_burst",
                    "oob_poll", "recon_surface", "run_playbook",
                    "waf_evasion_probe"}:
            # GET is not assumed read-only: real apps give it side effects.
            return "medium"
        if tool == "browser":
            action = str(args.get("action") or "").strip().lower()
            return "medium" if action in {
                "click", "fill", "press", "solve", "select", "upload",
                "type", "drag", "eval", "evaluate"} else "low"
        return "low"

    def check(self, tool: str, args: dict[str, Any], context: dict[str, Any] | None = None) -> GateDecision:
        context = context or {}
        args = dict(args or {})
        risk = self._risk(tool, args)
        signals: list[dict[str, Any]] = []
        effective = dict(args)
        active_taint = self.taint.active(intent_id=context.get("intent_id"))
        setup_roe_requires_approval = False
        if active_taint:
            signals.append({
                "signal": "taint_active", "weight": 0.3,
                "detail": f"{len(active_taint)} active taint label(s) for this run/intent",
                "labels": active_taint})

        if self.kill_switch_tripped:
            signals.append({"signal": "kill_switch", "weight": 1.0,
                            "detail": f"kill switch file exists: {self.kill_switch_path}"})
            return GateDecision(tool, risk, "deny", signals, 1.0,
                                "kill_switch_active",
                                ["clear the kill switch file to resume"],
                                effective, error="kill_switch",
                                message="all tool calls are frozen by the kill switch",
                                taint_labels=active_taint)

        roe_requires_approval = False
        if self.roe is not None:
            roe_decision = self.roe.evaluate(tool, effective)
            if not roe_decision.allowed:
                signals.append({"signal": "roe_denied", "weight": 1.0,
                                "detail": roe_decision.reason})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, roe_decision.reason,
                    ["adjust the call to satisfy the Rules of Engagement"],
                    effective, error="roe_denied", message=roe_decision.reason,
                    taint_labels=active_taint)
            roe_requires_approval = bool(roe_decision.requires_approval)
            if roe_requires_approval:
                signals.append({"signal": "roe_approval_required",
                                "weight": 0.9,
                                "detail": roe_decision.reason})

        if tool != "execute_code":
            leaked = contains_operator_secret(_args_text_blob(args))
            if leaked:
                signals.append({"signal": "operator_secret_in_arguments", "weight": 1.0,
                                "detail": f"argument contains {leaked}",
                                "env_var": leaked})
                return GateDecision(tool, risk, "deny", signals, 1.0,
                                    "operator_secret_blocked",
                                    ["use declared test accounts, not operator env secrets"],
                                    effective, error="operator_secret_blocked",
                                    message=f"argument contains operator secret {leaked}; blocked",
                                    taint_labels=active_taint)

        source_entry = None
        if tool == "fetch_source":
            if self.source_index is None or not self.source_index.entries:
                signals.append({"signal": "no_source_index", "weight": 1.0,
                                "detail": "no source index is configured"})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, "no_source_index",
                    ["pass --source-index with a manifest of pinned sources"],
                    effective, error="no_source_index",
                    message="fetch_source needs a configured source index",
                    taint_labels=active_taint)
            name = str(args.get("name") or "").strip()
            query = str(args.get("query") or "").strip()
            if name:
                source_entry = self.source_index.get(name)
                if source_entry is None:
                    signals.append({"signal": "unknown_source", "weight": 1.0,
                                    "detail": f"source {name!r} is not in the manifest"})
                    return GateDecision(
                        tool, risk, "deny", signals, 1.0, "unknown_source",
                        ["use a source name from the configured manifest"],
                        effective, error="unknown_source",
                        message=f"source {name!r} is not in the source manifest",
                        taint_labels=active_taint)
            else:
                if not query:
                    signals.append({"signal": "missing_source_query", "weight": 1.0,
                                    "detail": "fetch_source needs a name or an intent query"})
                    return GateDecision(
                        tool, risk, "deny", signals, 1.0, "missing_source_query",
                        ["pass name or query from the operator/planner intent"],
                        effective, error="missing_source_query",
                        message="fetch_source needs a source name or query",
                        taint_labels=active_taint)
                source_entry = self.source_index.select(query)
                if source_entry is None:
                    signals.append({"signal": "no_matching_source", "weight": 1.0,
                                    "detail": "no manifest entry matched the intent query"})
                    return GateDecision(
                        tool, risk, "deny", signals, 1.0, "no_matching_source",
                        ["refine the query or add a manifest entry"],
                        effective, error="no_matching_source",
                        message="no source manifest entry matched the intent query",
                        taint_labels=active_taint)
            effective["name"] = source_entry.name
            effective["_selected_by"] = "explicit" if name else "router"
            try:
                parsed_source = parse_strict_url(source_entry.source_url)
            except AmbiguousURLError as exc:
                signals.append({"signal": "invalid_source_url", "weight": 1.0,
                                "detail": str(exc)})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, "invalid_source_url",
                    ["fix the manifest source_url"], effective,
                    error="invalid_source_url", message=str(exc),
                    taint_labels=active_taint)
            if parsed_source.scheme not in {"http", "https"} or not parsed_source.host:
                signals.append({"signal": "invalid_source_url", "weight": 1.0,
                                "detail": "source_url must be absolute http(s)"})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, "invalid_source_url",
                    ["fix the manifest source_url"], effective,
                    error="invalid_source_url",
                    message="source_url must be absolute http(s)",
                    taint_labels=active_taint)

        if tool in {"http_request", "http_burst"}:
            raw_identity = str(args.get("identity") or "").strip()
            identity_name = normalize_identity_name(raw_identity,
                                                    self.identities)
            if identity_name:
                if self.identities is None or not self.identities.has(identity_name):
                    signals.append({"signal": "unknown_identity", "weight": 1.0,
                                    "detail": f"identity {identity_name!r} is not configured"})
                    return GateDecision(
                        tool, risk, "deny", signals, 1.0, "unknown_identity",
                        ["use an identity name from the operator config"],
                        effective, error="unknown_identity",
                        message=f"identity {identity_name!r} is not configured by the operator",
                        taint_labels=active_taint)
                signals.append({"signal": "identity_configured", "weight": 0.5,
                                "detail": f"operator identity {identity_name!r}"})
            elif raw_identity:
                effective["identity"] = ""
        elif tool in {"identity_diff", "auth_diff"}:
            if self.identities is None or not self.identities.names():
                signals.append({"signal": "no_identities", "weight": 1.0,
                                "detail": "no identity config is loaded"})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, "no_identities",
                    ["pass --identities with an operator identity config"],
                    effective, error="no_identities",
                    message=f"{tool} needs an operator identity config",
                    taint_labels=active_taint)
            raw = args.get("identities")
            if raw is None:
                names = self.identities.names()
            elif isinstance(raw, str):
                names = [part.strip() for part in raw.split(",") if part.strip()]
            else:
                names = [str(item).strip() for item in raw if str(item).strip()]
            if tool == "auth_diff":
                if args.get("include_anonymous") \
                        and "anonymous" not in names:
                    names = [*names, "anonymous"]
                unknown = [
                    name for name in names
                    if not self.identities.has(name)
                    and normalize_identity_name(name, self.identities)]
            else:
                unknown = [name for name in names
                           if not self.identities.has(name)]
            if unknown:
                signals.append({"signal": "unknown_identity", "weight": 1.0,
                                "detail": f"unknown identities: {', '.join(unknown)}"})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, "unknown_identity",
                    ["use identity names from the operator config"],
                    effective, error="unknown_identity",
                    message=f"unknown identities: {', '.join(unknown)}",
                    taint_labels=active_taint)
            effective["identities"] = names
            if tool == "auth_diff":
                steps = args.get("setup_steps")
                if isinstance(steps, list):
                    for step in steps:
                        if not isinstance(step, dict):
                            continue
                        step_url = str(step.get("url") or args.get("url") or "")
                        step_method = str(step.get("method") or "GET").upper()
                        if step_url:
                            ok_step, step_reason, step_parsed = strict_url_allowed(
                                self.scope, step_url)
                            if (not ok_step and step_parsed is not None
                                    and self.host_registry.is_approved(step_parsed.host)):
                                ok_step, step_reason = True, ""
                            if not ok_step:
                                return GateDecision(
                                    tool, risk, "deny", signals, 1.0,
                                    step_reason,
                                    ["use in-scope absolute http(s) URLs in setup_steps"],
                                    effective, error="out_of_scope",
                                    message=step_reason,
                                    taint_labels=active_taint)
                            assert step_parsed is not None
                            step_viol = self.never_list.check_host(step_parsed.host)
                            if step_viol is not None:
                                signals.append({"signal": "never_list_violation",
                                                "weight": 1.0,
                                                "detail": step_viol.message})
                                return GateDecision(
                                    tool, risk, "deny", signals, 1.0,
                                    "never_list_violation",
                                    ["avoid never-list hosts in setup_steps"],
                                    effective, error="never_list_violation",
                                    message=step_viol.message,
                                    taint_labels=active_taint)
                            if self.roe is not None:
                                step_roe = self.roe.evaluate(
                                    "http_request",
                                    {"method": step_method, "url": step_url})
                                if not step_roe.allowed:
                                    signals.append({"signal": "roe_denied",
                                                    "weight": 1.0,
                                                    "detail": step_roe.reason})
                                    return GateDecision(
                                        tool, risk, "deny", signals, 1.0,
                                        step_roe.reason,
                                        ["adjust setup_steps to satisfy Rules of Engagement"],
                                        effective, error="roe_denied",
                                        message=step_roe.reason,
                                        taint_labels=active_taint)
                                if step_roe.requires_approval:
                                    setup_roe_requires_approval = True
                                    signals.append({
                                        "signal": "roe_approval_required",
                                        "weight": 0.9,
                                        "detail": step_roe.reason})
                            if self.policy is not None:
                                step_ok, step_pol_reason, step_pol_reasons = self.policy.check(
                                    "http_request",
                                    {"method": step_method, "url": step_url})
                                if not step_ok:
                                    signals.append({"signal": "policy_denied",
                                                    "weight": 1.0,
                                                    "detail": step_pol_reason,
                                                    "reasons": step_pol_reasons})
                                    return GateDecision(
                                        tool, risk, "deny", signals, 1.0,
                                        "policy_denied",
                                        ["adjust setup_steps to satisfy operator policy"],
                                        effective, error="policy_denied",
                                        message=step_pol_reason,
                                        taint_labels=active_taint)

        if tool in {"http_request", "identity_diff", "auth_diff", "http_burst"} \
                and args.get("tls_impersonate") is not None:
            try:
                tls_profile = normalize_impersonate(args.get("tls_impersonate"))
            except ValueError as exc:
                signals.append({"signal": "unsupported_tls_impersonate",
                                "weight": 1.0, "detail": str(exc)})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0,
                    "unsupported_tls_impersonate",
                    ["use a supported tls_impersonate profile such as "
                     "'chrome', 'firefox' or 'safari'"],
                    effective, error="unsupported_tls_impersonate",
                    message=str(exc), taint_labels=active_taint)
            if tls_profile:
                effective["tls_impersonate"] = tls_profile
                signals.append({"signal": "tls_impersonate_requested",
                                "weight": 0.4,
                                "detail": f"TLS fingerprint profile {tls_profile!r} requested"})

        violation = None
        if tool == "shell":
            violation = self.never_list.check_shell(
                str(args.get("command") or ""), cwd=self.workspace)
        elif tool in {"read_file", "write_file", "inspect_evidence"}:
            violation = self.never_list.check_path(
                str(args.get("path") or args.get("sha256_or_path") or ""),
                cwd=self.workspace)
        elif tool in {"http_request", "browser", "fetch_source", "identity_diff",
                      "auth_diff", "http_burst", "oob_poll", "recon_surface",
                      "run_playbook", "knowledge_retrieve",
                      "waf_evasion_probe", "ffuf", "sqlmap"}:
            url = (source_entry.source_url if tool in {
                "fetch_source", "knowledge_retrieve"}
                and source_entry is not None else str(args.get("url") or ""))
            if url:
                host = ""
                try:
                    host = parse_strict_url(url).host
                except AmbiguousURLError:
                    host = urlsplit(url).hostname or ""
                violation = self.never_list.check_host(host)
        if violation is not None:
            signals.append({"signal": "never_list_violation", "weight": 1.0,
                            "detail": violation.message,
                            "kind": violation.kind,
                            "pattern": violation.pattern})
            return GateDecision(
                tool, risk, "deny", signals, 1.0, "never_list_violation",
                ["avoid never-list paths, commands, and hosts; extend the list "
                 "with --never-list"],
                effective, error="never_list_violation",
                message=violation.message, taint_labels=active_taint)

        if tool in {"http_request", "identity_diff", "auth_diff", "http_burst",
                    "oob_poll", "recon_surface", "run_playbook",
                    "waf_evasion_probe", "ffuf", "sqlmap"}:
            url = str(args.get("url") or "")
            ok, reason, parsed = strict_url_allowed(self.scope, url)
            if not ok and parsed is not None and self.host_registry.is_approved(parsed.host):
                ok, reason = True, ""
            if not ok:
                signal_name = "ambiguous_url" if reason.startswith("ambiguous_url") else "out_of_scope"
                signals.append({"signal": signal_name, "weight": 1.0, "detail": reason})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, reason,
                    ["use an absolute http(s) URL on an approved host"],
                    effective, error=signal_name if signal_name == "ambiguous_url" else "out_of_scope",
                    message=reason, taint_labels=active_taint)
            assert parsed is not None
            signals.append({"signal": "url_strict_and_in_scope", "weight": 0.6,
                            "detail": f"host {parsed.host} approved"})
            paused = self._paused_denial(tool, risk, signals, effective,
                                         parsed.host, active_taint)
            if paused is not None:
                return paused
            signals.append({"signal": "identify_header_injected", "weight": 0.6,
                            "detail": f"{self.identify[0]} is operator-controlled"})
            semantics = method_semantics(str(args.get("method") or "GET"))
            signals.append({"signal": "http_method_semantics", "weight": 0.4,
                            "detail": "method safety and replay safety are separate",
                            **semantics})
        elif tool == "browser":
            action = str(args.get("action") or "").strip().lower()
            effective["action"] = action
            url = str(args.get("url") or "")
            if action in {"goto", "new_tab", "solve", "xss_probe",
                          "xss_post_probe", "xss_header_probe",
                          "xss_postmessage_probe"} and url:
                ok, reason, parsed = strict_url_allowed(self.scope, url)
                if not ok and parsed is not None and self.host_registry.is_approved(parsed.host):
                    ok, reason = True, ""
                if not ok:
                    signal_name = "ambiguous_url" if reason.startswith("ambiguous_url") else "out_of_scope"
                    signals.append({"signal": signal_name, "weight": 1.0, "detail": reason})
                    return GateDecision(
                        tool, risk, "deny", signals, 1.0, reason,
                        ["navigate only to approved hosts"],
                        effective, error=signal_name if signal_name == "ambiguous_url" else "out_of_scope",
                        message=reason, taint_labels=active_taint)
                assert parsed is not None
                signals.append({"signal": "url_strict_and_in_scope", "weight": 0.6,
                                "detail": f"host {parsed.host} approved"})
                paused = self._paused_denial(tool, risk, signals, effective,
                                             parsed.host, active_taint)
                if paused is not None:
                    return paused
            signals.append({"signal": "identify_header_shared", "weight": 0.5,
                            "detail": "browser context carries operator header"})
        elif tool == "shell":
            result = self.shell_policy.validate(
                str(args.get("command") or ""),
                self.scope, self.identify,
                extra_headers=self.extra_headers)
            if not result.ok:
                signals.append({"signal": result.reason, "weight": 1.0,
                                "detail": result.error})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, result.reason,
                    ["use an allowlisted local command, or curl/wget with an in-scope URL, "
                     "or http_request for network work"],
                    effective, error="shell_policy_violation", message=result.error,
                    taint_labels=active_taint)
            if _shell_python_script_has_network(
                    str(args.get("command") or ""), self.workspace):
                signals.append({"signal": "shell_network_requires_http_request",
                                "weight": 1.0,
                                "detail": "python script in workspace uses network"})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0,
                    "shell_network_requires_http_request",
                    ["use http_request for network work, not a workspace script"],
                    effective, error="shell_policy_violation",
                    message="python script in workspace uses network; use http_request",
                    taint_labels=active_taint)
            shell_method = _shell_command_method(
                str(args.get("command") or ""))
            for shell_url in result.urls:
                try:
                    parsed_shell = parse_strict_url(shell_url)
                except AmbiguousURLError as exc:
                    return GateDecision(
                        tool, risk, "deny", signals, 1.0, f"ambiguous_url: {exc}",
                        ["use an explicit unambiguous http(s) URL in shell commands"],
                        effective, error="ambiguous_url", message=str(exc),
                        taint_labels=active_taint)
                host_viol = self.never_list.check_host(parsed_shell.host)
                if host_viol is not None:
                    signals.append({"signal": "never_list_violation", "weight": 1.0,
                                    "detail": host_viol.message,
                                    "kind": host_viol.kind,
                                    "pattern": host_viol.pattern})
                    return GateDecision(
                        tool, risk, "deny", signals, 1.0, "never_list_violation",
                        ["avoid never-list hosts in shell commands"],
                        effective, error="never_list_violation",
                        message=host_viol.message, taint_labels=active_taint)
                if self.roe is not None:
                    url_roe = self.roe.evaluate(
                        "shell", {"url": shell_url, "method": shell_method})
                    if not url_roe.allowed:
                        signals.append({"signal": "roe_denied", "weight": 1.0,
                                        "detail": url_roe.reason})
                        return GateDecision(
                            tool, risk, "deny", signals, 1.0, url_roe.reason,
                            ["adjust shell URL to satisfy Rules of Engagement"],
                            effective, error="roe_denied",
                            message=url_roe.reason, taint_labels=active_taint)
                    if url_roe.requires_approval:
                        setup_roe_requires_approval = True
                        signals.append({"signal": "roe_approval_required",
                                        "weight": 0.9,
                                        "detail": url_roe.reason})
            effective["command"] = result.command
            signals.extend(result.signals)
        elif tool == "fetch_source":
            assert source_entry is not None
            signals.append({"signal": "source_allowlisted", "weight": 0.6,
                            "detail": f"source {source_entry.name} is pinned in the manifest",
                            "name": source_entry.name,
                            "source_url": source_entry.source_url,
                            "sha256": source_entry.sha256})
            paused = self._paused_denial(tool, risk, signals, effective,
                                         parsed_source.host, active_taint)
            if paused is not None:
                return paused
            signals.append({"signal": "identify_header_injected", "weight": 0.6,
                            "detail": f"{self.identify[0]} is operator-controlled"})
        elif tool == "execute_code":
            signals.append({"signal": "codemode_inner_calls_gated", "weight": 0.6,
                            "detail": "every inner call re-enters this gate"})

        if self.policy is not None:
            allowed, policy_reason, policy_reasons = self.policy.check(tool, effective)
            if not allowed:
                signals.append({"signal": "policy_denied", "weight": 1.0,
                                "detail": policy_reason,
                                "reasons": policy_reasons})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, "policy_denied",
                    ["adjust the request to satisfy the operator policy or "
                     "update the policy file"],
                    effective, error="policy_denied", message=policy_reason,
                    taint_labels=active_taint)
            signals.append({"signal": "policy_allowed", "weight": 0.4,
                            "detail": "operator policy passed"})

        roe_requires_approval = roe_requires_approval or setup_roe_requires_approval
        taint_escalated = bool(
            active_taint
            and risk in {"medium", "high"}
            and tool in {"shell", "execute_code", "run_script", "write_file",
                         "ffuf", "sqlmap", "mcp_call"}
            and any(
                float(item.get("confidence") or 0.0) >= 0.75
                and str(item.get("reason") or "") in {
                    "deception_signal", "honeypot_suspected"}
                for item in active_taint))
        if taint_escalated:
            signals.append({
                "signal": "taint_escalated", "weight": 0.85,
                "detail": "active deception/honeypot taint elevates approval requirement"})
        disposition = "restrict" if tool == "shell" else "allow"
        reason = "shell_restricted_verifiable" if tool == "shell" else "gate_allow"
        if self.approval_mode == "risk":
            needs_approval = (
                self._risk_requires_approval(tool, effective, risk)
                or roe_requires_approval
                or taint_escalated)
            if not needs_approval:
                signals.append({
                    "signal": "risk_mode_auto_approved", "weight": 0.4,
                    "detail": "read-only in-scope tool auto-approved by risk mode"})
        else:
            needs_approval = (
                (risk in {"medium", "high"} and self.approval_mode != "allow")
                or roe_requires_approval)
        if needs_approval:
            approved, approval_reason, approval_disposition = self.approval.request(
                tool, effective, risk, context,
                force=roe_requires_approval)
            if not approved:
                signals.append({"signal": "approval_required", "weight": 0.8,
                                "detail": approval_reason})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, approval_reason,
                    ["operator can approve with an approver or switch mode to ask/allow "
                     "for non-production targets"],
                    effective, error="approval_blocked", message=approval_reason,
                    taint_labels=active_taint)
            signals.append({"signal": "approval_granted", "weight": 0.5,
                            "detail": approval_reason})
            disposition = "allow" if tool != "shell" else "restrict"
            reason = approval_reason
        if self.policy is not None:
            # Re-check and record atomically: concurrent calls cannot all pass
            # a stale pre-approval check and overrun the request caps.
            if hasattr(self.policy, "check_and_record"):
                allowed, policy_reason, policy_reasons = (
                    self.policy.check_and_record(tool, effective))
            else:
                allowed, policy_reason, policy_reasons = (
                    self.policy.check(tool, effective))
                if allowed:
                    self.policy.record(tool, effective)
            if not allowed:
                signals.append({"signal": "policy_denied", "weight": 1.0,
                                "detail": policy_reason,
                                "reasons": policy_reasons})
                return GateDecision(
                    tool, risk, "deny", signals, 1.0, "policy_denied",
                    ["adjust the request to satisfy the operator policy or "
                     "update the policy file"],
                    effective, error="policy_denied", message=policy_reason,
                    taint_labels=active_taint)
        confidence = min(1.0, 0.5 + 0.1 * len(signals))
        return GateDecision(tool, risk, disposition, signals, confidence, reason,
                            [], effective, taint_labels=active_taint)

    def record(self, decision: GateDecision, context: dict[str, Any] | None = None) -> None:
        context = context or {}
        payload = {
            "run_id": self.run_id, **decision.to_dict(),
            "role": context.get("role"), "intent_id": context.get("intent_id"),
        }
        if context.get("via"):
            payload["via"] = context["via"]
            payload["script_id"] = context.get("script_id")
        self.store.append("gate.decision", payload)
