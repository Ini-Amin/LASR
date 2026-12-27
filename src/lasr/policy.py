"""Operator-controlled execution policy checked at the single gate.

No bounty assumptions are hardcoded: an empty policy allows everything.
The operator supplies a JSON file (mode 600) with optional HTTP rules,
tool allow/deny lists, request caps, and canary detection overrides.
"""
from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import threading
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

HTTP_TOOLS = {"http_request", "identity_diff", "auth_diff", "http_burst",
              "oob_poll", "recon_surface", "run_playbook",
              "waf_evasion_probe", "ffuf", "sqlmap"}
_SHELL_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


_BROWSER_NAV_ACTIONS = {
    "goto", "new_tab", "solve", "xss_probe", "xss_post_probe",
    "xss_header_probe", "xss_postmessage_probe",
}


def _browser_action(args: dict[str, Any]) -> str:
    return str(args.get("action") or "").strip().lower()


def _shell_command_method(command: str) -> str:
    """Best-effort HTTP method used by curl/wget in a shell command."""
    lowered = command.lower()
    if "curl" not in lowered:
        method_match = re.search(
            r"(?:^|\s)--method(?:=|\s+)['\"]?([A-Za-z]+)", command)
        if method_match:
            return method_match.group(1).upper()
        if "wget" in lowered and re.search(
                r"\s--(?:post|body)-(?:data|file)", command):
            return "POST"
        return "GET"
    match = re.search(r"(?:^|\s)(?:-[A-Za-z]*X|--request)\s*=?\s*['\"]?([A-Za-z]+)", command)
    if match:
        return match.group(1).upper()
    if re.search(r"(?:^|\s)-[A-Za-z]*I(?:\s|$)|--head\b", command):
        return "HEAD"
    if re.search(r"(?:^|\s)-[A-Za-z]*[TdF](?:\S|$)", command) or re.search(
            r"(?:^|\s)--(?:upload-file|form|form-string|json|"
            r"data(?:-raw|-binary|-urlencode|-ascii)?)(?:\s|=|$)", command):
        return "POST"
    if re.search(r"(?:^|\s)-[A-Za-z]*G(?:\s|$)|--get\b", command):
        return "GET"
    return "GET"


def _path_variants(raw_path: str) -> tuple[str, ...]:
    """Return raw and progressively decoded/normalized path variants."""
    raw = str(raw_path or "/").replace("\\", "/")
    forms: list[str] = [raw]
    cur = raw
    for _ in range(3):
        dec = unquote(cur).replace("\\", "/")
        if dec == cur:
            break
        forms.append(dec)
        cur = dec
    variants: list[str] = []
    seen: set[str] = set()
    for form in forms:
        candidate = form if form.startswith("/") else "/" + form
        while "//" in candidate:
            candidate = candidate.replace("//", "/")
        normalized = posixpath.normpath(candidate)
        if not normalized.startswith("/"):
            normalized = "/" + normalized
        for item in (candidate, normalized):
            if item not in seen:
                seen.add(item)
                variants.append(item)
    return tuple(variants)


class PolicyGate:
    def __init__(self, config: dict[str, Any] | None = None):
        cfg = dict(config or {})
        self.config = cfg
        http = dict(cfg.get("http") or {})
        self.allow_methods = {str(m).upper()
                              for m in (http.get("allow_methods") or [])}
        self.deny_methods = {str(m).upper()
                             for m in (http.get("deny_methods") or [])}
        self.allow_paths = [str(p) for p in (http.get("allow_paths") or [])]
        self.deny_paths = [str(p) for p in (http.get("deny_paths") or [])]
        self.max_requests_total = int(http.get("max_requests_total") or 0)
        self.max_requests_per_host = int(http.get("max_requests_per_host") or 0)
        self.max_requests_per_path = int(http.get("max_requests_per_path") or 0)
        self.require_identity = bool(http.get("require_identity", False))
        tools = dict(cfg.get("tools") or {})
        self.tool_allow = {str(t) for t in (tools.get("allow") or [])}
        self.tool_deny = {str(t) for t in (tools.get("deny") or [])}
        self.canary = dict(cfg.get("canary") or {})
        self._lock = threading.Lock()
        self._total = 0
        self._by_host: dict[str, int] = {}
        self._by_path: dict[str, int] = {}

    @classmethod
    def load(cls, path: str | Path) -> "PolicyGate":
        path = Path(path)
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("policy config must be a JSON object")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return cls(data)

    @staticmethod
    def _http_targets(tool: str, args: dict[str, Any]) -> list[tuple[str, str]]:
        if tool in HTTP_TOOLS:
            url = str(args.get("url") or "")
            if not url.strip():
                return []
            raw_method = str(args.get("method") or "").strip().upper()
            if not raw_method:
                raw_method = ("POST" if tool == "sqlmap"
                              and str(args.get("data") or "").strip()
                              else "GET")
            return [(raw_method, url)]
        if tool == "browser" and _browser_action(args) in _BROWSER_NAV_ACTIONS \
                and str(args.get("url") or "").strip():
            method = ("POST" if _browser_action(args) == "xss_post_probe"
                      else "GET")
            return [(method, str(args.get("url") or ""))]
        if tool == "shell":
            command = str(args.get("command") or "")
            method = _shell_command_method(command)
            return [(method, url) for url in _SHELL_URL_RE.findall(command)]
        return []

    @staticmethod
    def _http_target(tool: str, args: dict[str, Any]) -> tuple[str, str] | None:
        targets = PolicyGate._http_targets(tool, args)
        return targets[0] if targets else None

    @staticmethod
    def _path_matches(path: str, patterns: list[str]) -> bool:
        return any(fnmatch.fnmatch(path, pattern) for pattern in patterns)

    def _evaluate_one(self, tool: str, args: dict[str, Any],
                      method: str, url: str, counted_tool: bool,
                      reasons: list[str], *,
                      pending_total: int = 0,
                      pending_host: dict[str, int] | None = None,
                      pending_path: dict[str, int] | None = None
                      ) -> tuple[str, str] | None:
        if self.allow_methods and method not in self.allow_methods:
            reasons.append(f"method {method} is not allowed by policy")
        if method in self.deny_methods:
            reasons.append(f"method {method} is denied by policy")
        parsed = urlsplit(url)
        raw_path = parsed.path or "/"
        variants = _path_variants(raw_path)
        canonical_path = variants[-1]
        if self.deny_paths and any(
                self._path_matches(variant, self.deny_paths)
                for variant in variants):
            reasons.append(f"path {raw_path!r} is denied by policy")
        if self.allow_paths and not all(
                self._path_matches(variant, self.allow_paths)
                for variant in variants):
            reasons.append(f"path {raw_path!r} is not in the policy allow list")
        if self.require_identity and tool in {"http_request", "http_burst"} \
                and not str(args.get("identity") or "").strip():
            reasons.append(f"policy requires an identity on {tool}")
        if not counted_tool:
            return None
        host = parsed.hostname or ""
        path_key = f"{host}{canonical_path}"
        pending_host = pending_host or {}
        pending_path = pending_path or {}
        if self.max_requests_total and \
                self._total + pending_total >= self.max_requests_total:
            reasons.append(
                f"policy max_requests_total {self.max_requests_total} reached")
        if self.max_requests_per_host \
                and self._by_host.get(host, 0) + pending_host.get(host, 0) \
                >= self.max_requests_per_host:
            reasons.append(
                f"policy max_requests_per_host {self.max_requests_per_host} "
                f"reached for {host}")
        if self.max_requests_per_path \
                and self._by_path.get(path_key, 0) \
                + pending_path.get(path_key, 0) >= self.max_requests_per_path:
            reasons.append(
                f"policy max_requests_per_path {self.max_requests_per_path} "
                f"reached for {path_key}")
        return host, path_key

    def _evaluate_unlocked(self, tool: str, args: dict[str, Any], *,
                           record: bool = False) -> tuple[bool, str, list[str]]:
        reasons: list[str] = []
        if tool in self.tool_deny:
            reasons.append(f"tool {tool!r} is denied by policy")
        if self.tool_allow and tool not in self.tool_allow:
            reasons.append(f"tool {tool!r} is not in the policy allow list")
        targets = self._http_targets(tool, args)
        counted_tool = bool(
            tool in {"http_request", "shell", "ffuf", "sqlmap"} or (
                tool == "browser" and _browser_action(args) in _BROWSER_NAV_ACTIONS
                and str(args.get("url") or "").strip()
            )
        )
        keys: list[tuple[str, str]] = []
        pending_host: dict[str, int] = {}
        pending_path: dict[str, int] = {}
        for method, url in targets:
            key = self._evaluate_one(
                tool, args, method, url, counted_tool, reasons,
                pending_total=len(keys), pending_host=pending_host,
                pending_path=pending_path)
            if key is not None:
                keys.append(key)
                host, path_key = key
                pending_host[host] = pending_host.get(host, 0) + 1
                pending_path[path_key] = pending_path.get(path_key, 0) + 1
        if not reasons and record and counted_tool and targets:
            for host, path_key in keys:
                self._total += 1
                self._by_host[host] = self._by_host.get(host, 0) + 1
                self._by_path[path_key] = self._by_path.get(path_key, 0) + 1
        return (not reasons), "; ".join(reasons), reasons

    def check(self, tool: str, args: dict[str, Any]) -> tuple[bool, str, list[str]]:
        with self._lock:
            return self._evaluate_unlocked(tool, args, record=False)

    def check_and_record(self, tool: str, args: dict[str, Any]) -> tuple[bool, str, list[str]]:
        with self._lock:
            return self._evaluate_unlocked(tool, args, record=True)

    def record(self, tool: str, args: dict[str, Any]) -> None:
        if tool in {
                "identity_diff", "auth_diff", "http_burst",
                "oob_poll", "recon_surface", "run_playbook"}:
            return  # inner http_request calls are counted individually
        targets = self._http_targets(tool, args)
        counted_tool = bool(
            tool in {"http_request", "shell", "ffuf", "sqlmap"} or (
                tool == "browser" and _browser_action(args) in _BROWSER_NAV_ACTIONS
                and str(args.get("url") or "").strip()
            )
        )
        if not targets or not counted_tool:
            return
        with self._lock:
            for _method, url in targets:
                parsed = urlsplit(url)
                host = parsed.hostname or ""
                canonical_path = _path_variants(parsed.path or "/")[-1]
                path_key = f"{host}{canonical_path}"
                self._total += 1
                self._by_host[host] = self._by_host.get(host, 0) + 1
                self._by_path[path_key] = self._by_path.get(path_key, 0) + 1

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {"total": self._total, "by_host": dict(self._by_host),
                    "by_path": dict(self._by_path)}
