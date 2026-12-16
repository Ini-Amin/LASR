"""Tools the hunt engine exposes to the model.

Every call and result is recorded in the LASR event store. HTTP requests are
scope-checked against an explicit host allowlist and always carry the
operator identification header. The shell tool is operator-trusted: it runs
with the operator's privileges inside the per-run workspace, so only run
hunts where that trust level is intended.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .store import EventStore

SEVERITIES = ("critical", "high", "medium", "low", "info")
MAX_HTTP_BYTES = 1_000_000
MAX_SHELL_CHARS = 32_768
MAX_FILE_BYTES = 1_000_000


def _normalise_host(value: str) -> str:
    host = value.strip().lower()
    if "://" in host:
        host = urlsplit(host).hostname or ""
    host = host.split("/")[0].split(":")[0].rstrip(".")
    return host


@dataclass(frozen=True)
class HuntScope:
    """Explicit host allowlist. Entries are exact hosts or ``*.example.com``."""

    allowed_hosts: tuple[str, ...]

    @classmethod
    def build(cls, target: str | None = None, scope: Any = None) -> "HuntScope":
        hosts: list[str] = []
        if target:
            host = _normalise_host(target)
            if not host:
                raise ValueError(f"target URL has no host: {target}")
            hosts.append(host)
        entries: list[str] = []
        if isinstance(scope, str):
            entries = scope.split(",")
        elif scope:
            for item in scope:
                entries.extend(str(item).split(","))
        for entry in entries:
            entry = entry.strip().lower()
            if not entry:
                continue
            if entry.startswith("*."):
                hosts.append("*." + _normalise_host(entry[2:]))
            else:
                hosts.append(_normalise_host(entry))
        hosts = sorted({h for h in hosts if h and h != "*."})
        if not hosts:
            raise ValueError("hunt scope is empty: pass --target and/or --scope hosts")
        return cls(tuple(hosts))

    def allows(self, host: str | None) -> bool:
        if not host:
            return False
        host = host.lower().rstrip(".")
        for entry in self.allowed_hosts:
            if entry.startswith("*."):
                suffix = entry[1:]  # ".example.com"
                if host.endswith(suffix) and host != entry[2:]:
                    return True
            elif host == entry:
                return True
        return False


def parse_identify_header(value: str) -> tuple[str, str]:
    if ":" not in value:
        raise ValueError("identify header must look like 'X-Bug-Bounty: Ini-Amin'")
    name, _, header_value = value.partition(":")
    name, header_value = name.strip(), header_value.strip()
    if not name or not header_value or any(c in name for c in " \t\r\n:"):
        raise ValueError("identify header must look like 'X-Bug-Bounty: Ini-Amin'")
    if any(ord(c) < 32 or ord(c) == 127 for c in header_value):
        raise ValueError("identify header value contains control characters")
    return name, header_value


def _schema(name: str, description: str, properties: dict[str, Any],
            required: list[str]) -> dict[str, Any]:
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": properties, "required": required}}}


TOOL_SCHEMAS: list[dict[str, Any]] = [
    _schema("http_request",
            "Send an HTTP request to an in-scope host. The operator identification "
            "header is always added and cannot be removed. Out-of-scope hosts are denied.",
            {"method": {"type": "string", "description": "HTTP method, e.g. GET, POST, PUT, DELETE"},
             "url": {"type": "string", "description": "Absolute http(s) URL on an in-scope host"},
             "headers": {"type": "object", "additionalProperties": {"type": "string"}},
             "body": {"type": "string", "description": "Request body (text)"},
             "follow_redirects": {"type": "boolean", "default": True},
             "timeout": {"type": "number", "description": "Seconds, max 120", "default": 30},
             "max_bytes": {"type": "integer", "description": "Response body cap", "default": 65536}},
            ["method", "url"]),
    _schema("shell",
            "Run a shell command in the per-run workspace (operator-trusted). "
            "Use for recon tools, curl, scripting, and verification.",
            {"command": {"type": "string"},
             "timeout": {"type": "number", "description": "Seconds, max 600", "default": 60}},
            ["command"]),
    _schema("read_file", "Read a text file inside the run workspace.",
            {"path": {"type": "string"}}, ["path"]),
    _schema("write_file", "Write a text file inside the run workspace (creates parent dirs).",
            {"path": {"type": "string"}, "content": {"type": "string"}}, ["path", "content"]),
    _schema("record_finding",
            "Record a finding. Confirmed status requires verified=true plus concrete "
            "evidence and the verification method; anything else is held, not confirmed.",
            {"title": {"type": "string"},
             "severity": {"type": "string", "enum": list(SEVERITIES)},
             "description": {"type": "string"},
             "evidence": {"type": "string", "description": "Observed evidence, verbatim where possible"},
             "verification_method": {"type": "string",
                                     "description": "How the finding was verified end to end"},
             "verified": {"type": "boolean", "default": False}},
            ["title", "severity"]),
    _schema("add_note", "Record a fact or note (asset, endpoint, hypothesis, dead end).",
            {"text": {"type": "string"},
             "category": {"type": "string", "default": "note"}}, ["text"]),
]


BROWSER_SCHEMA = _schema(
    "browser",
    "Drive a real Camoufox browser (optional extra) inside the scope allowlist. "
    "Actions: goto(url), click(selector), fill(selector, value), press(key), "
    "text(), links(), forms(), eval(js), screenshot(), new_tab(url?), "
    "close_tab(tab_id?), list_tabs(). One shared browser for all workers; "
    "you reuse your current tab by default, pass tab_id to act on another "
    "tab. Navigation out of scope "
    "is blocked; the identification header is set on the browser context. If the "
    "browser is unavailable the tool returns browser_unavailable and you should "
    "continue with http_request.",
    {"action": {"type": "string",
                "enum": ["goto", "click", "fill", "press", "text", "links",
                         "forms", "eval", "screenshot", "new_tab",
                         "close_tab", "list_tabs"]},
     "tab_id": {"type": "string", "description": "Tab to act on (default: your current tab)"},
     "url": {"type": "string"},
     "selector": {"type": "string"},
     "value": {"type": "string"},
     "key": {"type": "string"},
     "js": {"type": "string"}},
    ["action"])

WORKER_TOOL_SCHEMAS: list[dict[str, Any]] = TOOL_SCHEMAS + [BROWSER_SCHEMA]


_TITLE_STOPWORDS = {"a", "an", "the", "in", "on", "at", "via", "of", "to",
                    "parameter", "param", "endpoint", "page", "found", "issue"}


def _finding_endpoint(text: str) -> tuple[str, tuple[str, ...]]:
    """Extract (path, query-param-names) from a URL or path in free text."""
    match = re.search(r"https?://[^\s'\"<>)]+", text)
    if not match:
        match = re.search(r"(?<![\w.])/[A-Za-z0-9_\-./~%]+(?:\?[^\s'\"<>)]*)?", text)
    if not match:
        return "", ()
    parsed = urlsplit(match.group(0).rstrip(".,;:"))
    params = tuple(sorted({name for name, _ in
                           parse_qsl(parsed.query, keep_blank_values=True)}))
    return parsed.path.rstrip("/") or "/", params


def finding_fingerprint(finding: dict[str, Any]) -> str:
    """Dedup key: normalised title tokens + endpoint/params + severity.

    Endpoint path segments and parameter names are stripped from the title
    tokens so "Reflected XSS in /search?q=" and "Reflected XSS on search
    parameter q" collide, while the same title on a different endpoint
    does not.
    """
    blob = " ".join(str(finding.get(k) or "") for k in
                    ("title", "description", "evidence"))
    path, params = "", ()
    for field_name in ("evidence", "description", "title"):
        path, params = _finding_endpoint(str(finding.get(field_name) or ""))
        if path:
            break
    named = re.findall(r"parameter\s+`?([A-Za-z_][\w-]*)", blob.lower())
    named += re.findall(r"`([A-Za-z_][\w-]*)`\s+parameter", blob.lower())
    params = tuple(sorted(set(params) | set(named)))
    drop = set(_TITLE_STOPWORDS) | set(params)
    drop.update(seg for seg in re.split(r"[^a-z0-9]+", path.lower()) if seg)
    tokens = sorted({tok for tok in re.split(r"[^a-z0-9]+",
                                              str(finding.get("title") or "").lower())
                     if tok and tok not in drop})
    key = "|".join([" ".join(tokens), path, ",".join(params),
                    str(finding.get("severity") or "info").lower()])
    return hashlib.sha256(key.encode()).hexdigest()[:16]


@dataclass
class ToolExecutor:
    store: EventStore
    run_id: str
    workspace: Path
    scope: HuntScope
    identify: tuple[str, str] = ("X-Bug-Bounty", "Ini-Amin")
    findings: list[dict[str, Any]] = field(default_factory=list)
    held_findings: list[dict[str, Any]] = field(default_factory=list)
    notes: list[dict[str, Any]] = field(default_factory=list)
    duplicate_findings: list[dict[str, Any]] = field(default_factory=list)
    browser: Any = None  # BrowserTool or None (single mode keeps v1 tools)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __post_init__(self) -> None:
        self.workspace = Path(self.workspace)
        self.workspace.mkdir(parents=True, exist_ok=True)

    def count_for_intent(self, intent_id: str) -> int:
        """Facts/findings a worker wrote back for one intent (write-back gate)."""
        with self._lock:
            return sum(1 for item in (*self.notes, *self.findings, *self.held_findings,
                                  *self.duplicate_findings)
                       if item.get("intent_id") == intent_id)

    # -- dispatch ---------------------------------------------------------
    def execute(self, name: str, arguments: dict[str, Any],
                context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        attribution = {"role": context.get("role"), "intent_id": context.get("intent_id")}
        self.store.append("hunt.tool_call", {"run_id": self.run_id, "tool": name,
                                             "arguments": arguments, **attribution})
        handler = {
            "http_request": self._http_request,
            "shell": self._shell,
            "read_file": self._read_file,
            "write_file": self._write_file,
            "record_finding": self._record_finding,
            "add_note": self._add_note,
            "browser": self._browser,
        }.get(name)
        if handler is None:
            result: dict[str, Any] = {"error": "unknown_tool", "tool": name}
        else:
            try:
                result = handler(arguments or {}, context)
            except Exception as exc:  # tool errors go back to the model, loop continues
                result = {"error": "tool_error", "tool": name, "message": str(exc)}
        self.store.append("hunt.tool_result", {"run_id": self.run_id, "tool": name,
                                               "result": _bounded_for_store(result),
                                               **attribution})
        return result

    def _browser(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        if self.browser is None:
            return {"error": "browser_unavailable",
                    "message": "browser tool is only wired in team mode"}
        return self.browser.execute(args, context)

    # -- http -------------------------------------------------------------
    def _http_request(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        method = str(args.get("method") or "GET").upper()
        url = str(args.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return {"error": "invalid_url", "url": url,
                    "message": "only absolute http(s) URLs are accepted"}
        if not self.scope.allows(parsed.hostname):
            denial = {"error": "out_of_scope", "denied": True, "url": url,
                      "host": parsed.hostname, "allowed_hosts": list(self.scope.allowed_hosts),
                      "message": "host is outside the hunt scope allowlist"}
            self.store.append("hunt.scope_denied", {"run_id": self.run_id, **denial})
            return denial
        headers: dict[str, str] = {}
        raw_headers = args.get("headers") or {}
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                if str(key).lower() == self.identify[0].lower():
                    continue  # identification header is operator-controlled
                headers[str(key)] = str(value)
        headers[self.identify[0]] = self.identify[1]
        headers.setdefault("User-Agent", "LASR-hunt/0.6 (autonomous security research)")
        body = args.get("body")
        data = body.encode() if isinstance(body, str) and body else None
        timeout = max(1.0, min(float(args.get("timeout") or 30), 120.0))
        max_bytes = max(1024, min(int(args.get("max_bytes") or 65536), MAX_HTTP_BYTES))
        follow = bool(args.get("follow_redirects", True))
        scope, run_id, store = self.scope, self.run_id, self.store

        class _RedirectHandler(urllib.request.HTTPRedirectHandler):
            max_redirections = 5

            def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: ANN001
                if not follow:
                    return None
                host = urlsplit(newurl).hostname
                if not scope.allows(host):
                    store.append("hunt.scope_denied", {
                        "run_id": run_id, "error": "out_of_scope_redirect", "denied": True,
                        "url": newurl, "host": host,
                        "allowed_hosts": list(scope.allowed_hosts)})
                    return None
                return super().redirect_request(req, fp, code, msg, hdrs, newurl)

        opener = urllib.request.build_opener(_RedirectHandler())
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        started = time.monotonic()
        try:
            with opener.open(request, timeout=timeout) as response:
                status, resp_headers, final_url = response.status, dict(response.headers.items()), response.geturl()
                raw = response.read(max_bytes + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            resp_headers = dict(exc.headers.items()) if exc.headers else {}
            final_url = exc.geturl() or url
            raw = exc.read(max_bytes + 1) if exc.fp else b""
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {"error": "request_failed", "url": url, "message": str(exc)}
        truncated = len(raw) > max_bytes
        raw = raw[:max_bytes]
        digest = self.store.put_evidence(raw, resp_headers.get("Content-Type", "application/octet-stream"))
        return {"status": status, "url": final_url, "headers": resp_headers,
                "body": raw.decode("utf-8", "replace"), "truncated": truncated,
                "byte_length": len(raw), "evidence_sha256": digest,
                "elapsed_seconds": round(time.monotonic() - started, 3)}

    # -- shell ------------------------------------------------------------
    def _shell(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        command = str(args.get("command") or "")
        if not command.strip():
            return {"error": "empty_command"}
        timeout = max(1.0, min(float(args.get("timeout") or 60), 600.0))
        env = {k: v for k, v in os.environ.items() if k != "LASR_LLM_API_KEY"}
        env["LASR_RUN_ID"] = self.run_id
        env["LASR_WORKSPACE"] = str(self.workspace)
        started = time.monotonic()
        try:
            proc = subprocess.run(command, shell=True, cwd=self.workspace, env=env,
                                  capture_output=True, text=True, timeout=timeout)
            stdout, stderr, exit_code, timed_out = proc.stdout, proc.stderr, proc.returncode, False
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            exit_code, timed_out = None, True
        result = {"exit_code": exit_code, "timed_out": timed_out,
                  "stdout": stdout[:MAX_SHELL_CHARS], "stderr": stderr[:MAX_SHELL_CHARS],
                  "stdout_truncated": len(stdout) > MAX_SHELL_CHARS,
                  "stderr_truncated": len(stderr) > MAX_SHELL_CHARS,
                  "elapsed_seconds": round(time.monotonic() - started, 3)}
        result["evidence_sha256"] = self.store.put_evidence(
            (stdout + "\n--- stderr ---\n" + stderr).encode(), "text/plain")
        return result

    # -- files ------------------------------------------------------------
    def _confined(self, raw_path: str) -> Path:
        candidate = (self.workspace / raw_path).resolve()
        if candidate != self.workspace.resolve() and self.workspace.resolve() not in candidate.parents:
            raise ValueError(f"path escapes the run workspace: {raw_path}")
        return candidate

    def _read_file(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        path = self._confined(str(args.get("path") or ""))
        if not path.is_file():
            return {"error": "not_found", "path": str(args.get("path"))}
        raw = path.read_bytes()[:MAX_FILE_BYTES + 1]
        return {"path": str(path.relative_to(self.workspace.resolve())),
                "content": raw[:MAX_FILE_BYTES].decode("utf-8", "replace"),
                "truncated": len(raw) > MAX_FILE_BYTES}

    def _write_file(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        content = str(args.get("content") or "")
        if len(content.encode()) > MAX_FILE_BYTES:
            return {"error": "too_large", "max_bytes": MAX_FILE_BYTES}
        path = self._confined(str(args.get("path") or ""))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return {"path": str(path.relative_to(self.workspace.resolve())),
                "byte_length": len(content.encode())}

    # -- findings / notes ---------------------------------------------------
    def _record_finding(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        severity = str(args.get("severity") or "info").lower()
        if severity not in SEVERITIES:
            return {"error": "invalid_severity", "allowed": list(SEVERITIES)}
        finding = {
            "id": uuid.uuid4().hex[:12],
            "title": str(args.get("title") or "").strip(),
            "severity": severity,
            "description": str(args.get("description") or ""),
            "evidence": str(args.get("evidence") or ""),
            "verification_method": str(args.get("verification_method") or ""),
            "verified": bool(args.get("verified", False)),
            "duplicate_count": 0,
        }
        if not finding["title"]:
            return {"error": "title_required"}
        confirmed = finding["verified"] and finding["evidence"].strip() \
            and finding["verification_method"].strip()
        finding["status"] = "confirmed" if confirmed else "held"
        if not confirmed:
            finding["held_reason"] = ("needs verified=true with concrete evidence and "
                                      "verification_method to be confirmed")
        context = context or {}
        finding["role"] = context.get("role")
        finding["intent_id"] = context.get("intent_id")
        finding["fingerprint"] = finding_fingerprint(finding)
        with self._lock:
            existing = next((f for f in (*self.findings, *self.held_findings)
                             if f.get("fingerprint") == finding["fingerprint"]), None)
            if existing is not None:
                existing["duplicate_count"] = existing.get("duplicate_count", 0) + 1
                upgraded = existing["status"] == "held" and confirmed
                if upgraded:
                    self.held_findings.remove(existing)
                    existing.update({k: finding[k] for k in
                                     ("description", "evidence", "verification_method",
                                      "verified", "role", "intent_id")})
                    existing["status"] = "confirmed"
                    existing.pop("held_reason", None)
                    self.findings.append(existing)
                duplicate = {**finding, "status": "duplicate",
                             "duplicate_of": existing["id"]}
                self.duplicate_findings.append(duplicate)
                result = {"recorded": upgraded, "status": "duplicate",
                          "duplicate_of": existing["id"],
                          "finding_status": existing["status"],
                          "duplicate_count": existing["duplicate_count"],
                          "title": existing["title"], "severity": severity,
                          "message": ("already recorded by another worker; "
                                      + ("held finding upgraded to confirmed. "
                                         if upgraded else "")
                                      + "do not re-verify, move on")}
                event = ("hunt.finding_upgraded" if upgraded
                         else "hunt.finding_duplicate")
                self.store.append(event, {"run_id": self.run_id, **duplicate,
                                          "existing_status": existing["status"]})
                return result
            (self.findings if confirmed else self.held_findings).append(finding)
        self.store.append("hunt.finding", {"run_id": self.run_id, **finding})
        return {"recorded": True, "status": finding["status"], "id": finding["id"],
                "title": finding["title"], "severity": severity,
                **({"held_reason": finding["held_reason"]} if not confirmed else {})}

    def _add_note(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        note = {"text": str(args.get("text") or ""), "category": str(args.get("category") or "note"),
                "role": context.get("role"), "intent_id": context.get("intent_id")}
        if not note["text"].strip():
            return {"error": "text_required"}
        with self._lock:
            self.notes.append(note)
        self.store.append("hunt.note", {"run_id": self.run_id, **note})
        return {"recorded": True, "category": note["category"]}


def _bounded_for_store(result: dict[str, Any], limit: int = 200_000) -> dict[str, Any]:
    """Keep event payloads sane; full bodies already live in evidence blobs."""
    bounded: dict[str, Any] = {}
    for key, value in result.items():
        if isinstance(value, str) and len(value) > limit:
            bounded[key] = value[:limit] + f"\n[truncated in event log, {len(value)} chars total]"
        else:
            bounded[key] = value
    return bounded
