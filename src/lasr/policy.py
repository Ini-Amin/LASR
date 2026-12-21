"""Operator-controlled execution policy checked at the single gate.

No bounty assumptions are hardcoded: an empty policy allows everything.
The operator supplies a JSON file (mode 600) with optional HTTP rules,
tool allow/deny lists, request caps, and canary detection overrides.
"""
from __future__ import annotations

import fnmatch
import json
import os
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

HTTP_TOOLS = {"http_request", "identity_diff", "auth_diff", "http_burst", "oob_poll"}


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
    def _http_target(tool: str, args: dict[str, Any]) -> tuple[str, str] | None:
        if tool in HTTP_TOOLS:
            return (str(args.get("method") or "GET").upper(),
                    str(args.get("url") or ""))
        if tool == "browser" and str(args.get("action") or "").lower() in {
                "goto", "new_tab"}:
            return "GET", str(args.get("url") or "")
        return None

    @staticmethod
    def _path_matches(path: str, patterns: list[str]) -> bool:
        return any(fnmatch.fnmatch(path, pattern) for pattern in patterns)

    def check(self, tool: str, args: dict[str, Any]) -> tuple[bool, str, list[str]]:
        reasons: list[str] = []
        if tool in self.tool_deny:
            reasons.append(f"tool {tool!r} is denied by policy")
        if self.tool_allow and tool not in self.tool_allow:
            reasons.append(f"tool {tool!r} is not in the policy allow list")
        target = self._http_target(tool, args)
        if target is not None:
            method, url = target
            if self.allow_methods and method not in self.allow_methods:
                reasons.append(f"method {method} is not allowed by policy")
            if method in self.deny_methods:
                reasons.append(f"method {method} is denied by policy")
            parsed = urlsplit(url)
            path = parsed.path or "/"
            if self.deny_paths and self._path_matches(path, self.deny_paths):
                reasons.append(f"path {path!r} is denied by policy")
            if self.allow_paths and not self._path_matches(path, self.allow_paths):
                reasons.append(f"path {path!r} is not in the policy allow list")
            if self.require_identity and tool in {"http_request", "http_burst"} \
                    and not str(args.get("identity") or "").strip():
                reasons.append(f"policy requires an identity on {tool}")
            if tool == "http_request":
                host = parsed.hostname or ""
                path_key = f"{host}{path}"
                with self._lock:
                    total = self._total
                    host_count = self._by_host.get(host, 0)
                    path_count = self._by_path.get(path_key, 0)
                if self.max_requests_total and total >= self.max_requests_total:
                    reasons.append(
                        f"policy max_requests_total {self.max_requests_total} reached")
                if self.max_requests_per_host \
                        and host_count >= self.max_requests_per_host:
                    reasons.append(
                        f"policy max_requests_per_host {self.max_requests_per_host} "
                        f"reached for {host}")
                if self.max_requests_per_path \
                        and path_count >= self.max_requests_per_path:
                    reasons.append(
                        f"policy max_requests_per_path {self.max_requests_per_path} "
                        f"reached for {path_key}")
        return (not reasons), "; ".join(reasons), reasons

    def record(self, tool: str, args: dict[str, Any]) -> None:
        target = self._http_target(tool, args)
        if target is None or tool in {"identity_diff", "auth_diff", "http_burst", "oob_poll"}:
            return  # inner http_request calls are counted individually
        _method, url = target
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        path = parsed.path or "/"
        path_key = f"{host}{path}"
        with self._lock:
            self._total += 1
            self._by_host[host] = self._by_host.get(host, 0) + 1
            self._by_path[path_key] = self._by_path.get(path_key, 0) + 1

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {"total": self._total, "by_host": dict(self._by_host),
                    "by_path": dict(self._by_path)}
