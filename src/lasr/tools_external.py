"""External fuzzer adapters (ffuf, sqlmap) behind the execution gate.

Every invocation is built from a fixed argv list (no shell), validates the
target URL with the strict URL policy and host scope, runs inside the run
workspace with a bounded timeout, and records stdout/stderr plus the parsed
result as hash-bound evidence. Wordlists and sqlmap output stay inside the
run workspace.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .secret_hygiene import sanitized_shell_env
from .tools_base import ToolExecutorState
from .tools_shell import _bounded_communicate
from .url_policy import AmbiguousURLError, parse_strict_url

MAX_FFUF_THREADS = 50
MAX_FFUF_TIME = 300
MAX_SQLMAP_LEVEL = 5
MAX_SQLMAP_RISK = 3
MAX_TOOL_OUTPUT_CHARS = 4000
MAX_EXTERNAL_OUTPUT_BYTES = 1_000_000
MAX_SQLMAP_DATA_CHARS = 4000

_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_MATCH_CODES_RE = re.compile(r"^[0-9]{3}(?:-[0-9]{3})?(?:,[0-9]{3}(?:-[0-9]{3})?)*$")
_TAMPER_RE = re.compile(r"^[A-Za-z0-9_]+(?:,[A-Za-z0-9_]+)*$")
_TECHNIQUE_RE = re.compile(r"^[BEUSTQ]{1,6}$")

DEFAULT_FFUF_WORDLIST: tuple[str, ...] = (
    ".env", ".env.bak", ".env.local", ".git/config", ".git/HEAD",
    ".svn/entries", ".DS_Store", "robots.txt", "sitemap.xml",
    "backup.zip", "backup.sql", "dump.sql", "db.sql", "database.sql",
    "config.json", "config.yml", "config.yaml", "settings.py",
    "app.py", "server-status", "phpinfo.php", "info.php", ".htaccess",
    "composer.json", "package.json", "yarn.lock", "Dockerfile",
    "docker-compose.yml", ".dockerignore", "swagger.json",
    "openapi.json", "api/docs", "actuator", "actuator/env",
    "actuator/health", "graphql", "metrics", "health", "status",
    "admin", "login", "register", "api", "api/v1", "api/v2",
    "server.js", "index.php.bak", "web.config", "error.log",
    "access.log", ".aws/credentials", ".ssh/id_rsa", "id_rsa",
    ".bash_history", ".npmrc", ".pypirc", ".netrc",
)


def find_binary(name: str) -> str | None:
    """Resolve an external binary on PATH (monkeypatched in tests)."""
    return shutil.which(name)


def build_ffuf_command(binary: str, url: str, wordlist: str | Path, *,
                        method: str = "GET",
                        headers: dict[str, str] | None = None,
                        match_codes: str = "",
                        threads: int = 10,
                        timeout: float = 10.0,
                        max_time: int = 60) -> list[str]:
    """Build a fixed ffuf argv (no shell)."""
    command = [
        binary, "-u", url, "-w", str(wordlist), "-json", "-noninteractive",
        "-s", "-t", str(int(threads)),
        "-timeout", str(max(1, int(timeout))),
        "-maxtime", str(int(max_time)),
        "-X", str(method or "GET").upper(),
    ]
    if match_codes:
        command.extend(["-mc", match_codes])
    for name, value in (headers or {}).items():
        command.extend(["-H", f"{name}: {value}"])
    return command


def parse_ffuf_output(stdout: str) -> list[dict[str, Any]]:
    """Parse ffuf -json newline-delimited JSON output."""
    results: list[dict[str, Any]] = []
    for raw_line in str(stdout or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        raw_input_obj = record.get("input")
        raw_input: dict[str, Any] = (
            raw_input_obj if isinstance(raw_input_obj, dict) else {})
        decoded: dict[str, Any] = {}
        for key, value in raw_input.items():
            if isinstance(value, str):
                try:
                    decoded[str(key)] = base64.b64decode(
                        value, validate=True).decode("utf-8", "replace")
                except Exception:
                    decoded[str(key)] = value
            else:
                decoded[str(key)] = value
        try:
            duration_ms = round(
                float(record.get("duration") or 0) / 1000.0, 3)
        except (TypeError, ValueError):
            duration_ms = 0.0
        results.append({
            "url": str(record.get("url") or ""),
            "input": decoded,
            "position": record.get("position"),
            "status": record.get("status"),
            "length": record.get("length"),
            "words": record.get("words"),
            "lines": record.get("lines"),
            "content_type": str(record.get("content-type") or ""),
            "redirectlocation": str(record.get("redirectlocation") or ""),
            "duration_ms": duration_ms,
        })
    return results


def build_sqlmap_command(binary: str, url: str, *, output_dir: str | Path,
                         tamper: str = "", level: int = 1,
                         risk: int = 1, technique: str = "",
                         timeout: float = 15.0,
                         data: str = "",
                         headers: dict[str, str] | None = None) -> list[str]:
    """Build a fixed sqlmap argv (no shell).

    Only a bounded subset of sqlmap options is exposed; there is no
    ``--os-shell``/``--file-read``/``--file-write``/``--sql-file`` option
    in this adapter.
    """
    command = [
        binary, "-u", url, "--batch", "--disable-coloring",
        "--output-dir", str(output_dir),
        "--timeout", str(max(1, int(timeout))),
        "--level", str(int(level)), "--risk", str(int(risk)),
        "--answers=follow=N,redirect=N",
    ]
    if headers:
        formatted = "\\n".join(
            f"{name}: {value}" for name, value in headers.items())
        command.append(f"--headers={formatted}")
    if tamper:
        command.append(f"--tamper={tamper}")
    if technique:
        command.append(f"--technique={technique}")
    if data:
        command.append(f"--data={data}")
    return command


def parse_sqlmap_output(stdout: str) -> list[dict[str, str]]:
    """Extract Parameter/Type/Title/Payload blocks from sqlmap output."""
    findings: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw_line in str(stdout or "").splitlines():
        line = raw_line.strip()
        if line.startswith("Parameter: "):
            if current is not None:
                findings.append(current)
            current = {"parameter": line[len("Parameter: "):].strip(),
                       "type": "", "title": "", "payload": ""}
        elif current is not None:
            if line.startswith("Type: "):
                current["type"] = line[len("Type: "):].strip()
            elif line.startswith("Title: "):
                current["title"] = line[len("Title: "):].strip()
            elif line.startswith("Payload: "):
                current["payload"] = line[len("Payload: "):].strip()
    if current is not None:
        findings.append(current)
    return findings


def _tail(text: str, limit: int = MAX_TOOL_OUTPUT_CHARS) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[-limit:]


class ExternalToolsMixin(ToolExecutorState):
    def _external_target_ok(self, tool: str, url: str) -> dict[str, Any] | None:
        try:
            parsed = parse_strict_url(url)
        except AmbiguousURLError as exc:
            return {"error": "ambiguous_url", "tool": tool,
                    "message": str(exc)}
        if not (self.scope.allows(parsed.host)
                or self.gate.host_registry.is_approved(parsed.host)):
            return {"error": "out_of_scope", "tool": tool,
                    "denied": True, "url": url, "host": parsed.host,
                    "allowed_hosts": list(self.scope.allowed_hosts),
                    "message": "host is outside the hunt scope allowlist"}
        guard = getattr(self, "network_guard", None)
        if guard is not None:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            allowed, reason = guard.check(parsed.host, port, scope=self.scope)
            if not allowed:
                return {"error": "network_blocked", "tool": tool,
                        "denied": True, "url": url, "host": parsed.host,
                        "message": reason or "destination blocked by network guard"}
        return None

    def _external_protected_headers(self) -> dict[str, str]:
        protected: dict[str, str] = {}
        for h_name, h_val in (getattr(self, "extra_headers", None) or {}).items():
            if str(h_name).strip() and str(h_val).strip():
                protected[str(h_name).strip()] = str(h_val).strip()
        identify = getattr(self, "identify", None)
        if isinstance(identify, tuple) and len(identify) == 2:
            h_name, h_val = str(identify[0]).strip(), str(identify[1]).strip()
            if h_name and h_val:
                protected[h_name] = h_val
        return protected

    def _validate_ffuf_wordlist_paths(
        self, url: str, method: str, wordlist: Path,
    ) -> dict[str, Any] | None:
        """Reject wordlist entries that violate PolicyGate or RoE path rules."""
        policy = getattr(self, "policy", None) or getattr(
            getattr(self, "gate", None), "policy", None)
        roe = getattr(self, "roe", None) or getattr(
            getattr(self, "gate", None), "roe", None)
        if policy is None and roe is None:
            return None
        try:
            lines = wordlist.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            return {"error": "wordlist_unreadable", "tool": "ffuf",
                    "message": str(exc)}
        for raw_entry in lines[:5000]:
            entry = raw_entry.strip()
            if not entry or entry.startswith("#"):
                continue
            candidate_url = url.replace("FUZZ", entry)
            if policy is not None:
                ok, reason, _ = policy.check(
                    "http_request", {"method": method, "url": candidate_url})
                if not ok:
                    return {"error": "policy_denied", "tool": "ffuf",
                            "denied": True, "entry": entry[:120],
                            "message": f"wordlist entry {entry!r} blocked by policy: {reason}"}
            if roe is not None:
                dec = roe.evaluate(
                    "http_request", {"method": method, "url": candidate_url})
                if not dec.allowed:
                    return {"error": "roe_denied", "tool": "ffuf",
                            "denied": True, "entry": entry[:120],
                            "message": f"wordlist entry {entry!r} blocked by RoE: {dec.reason}"}
        return None

    def _external_wordlist(self, raw: Any) -> tuple[Path | None, dict[str, Any] | None]:
        workspace = self.workspace.resolve()
        if raw is None or str(raw).strip() == "":
            candidate = workspace / "ffuf-default-wordlist.txt"
            if not candidate.is_file() or candidate.is_symlink():
                text = "\n".join(DEFAULT_FFUF_WORDLIST) + "\n"
                candidate.write_text(text, encoding="utf-8")
            return candidate, None
        candidate = (workspace / str(raw)).resolve()
        if candidate != workspace and workspace not in candidate.parents:
            return None, {"error": "invalid_wordlist",
                           "message": "wordlist must be inside the run workspace"}
        if not candidate.is_file():
            return None, {"error": "wordlist_not_found",
                           "message": f"wordlist not found: {raw}"}
        return candidate, None

    def _run_external(self, name: str, command: list[str], *,
                      timeout: float,
                      context: dict[str, Any] | None) -> dict[str, Any]:
        try:
            proc = subprocess.Popen(
                command, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, cwd=str(self.workspace), env=sanitized_shell_env(),
                shell=False, start_new_session=True)
        except FileNotFoundError:
            return {"error": "tool_unavailable", "tool": name,
                    "message": f"{name} binary was not found on PATH"}
        except OSError as exc:
            return {"error": "tool_failed", "tool": name,
                    "message": str(exc)}
        cap = min(
            MAX_EXTERNAL_OUTPUT_BYTES,
            int(getattr(getattr(self, "sandbox_limits", None),
                        "max_output_bytes", MAX_EXTERNAL_OUTPUT_BYTES)))
        stdout, stderr, timed_out, exit_code = _bounded_communicate(
            proc, timeout, cap)
        digest = self._put_evidence(
            (stdout + "\n--- stderr ---\n" + stderr).encode(
                "utf-8", "replace"), "text/plain", name, context)
        if timed_out:
            return {"error": "timeout", "tool": name,
                    "timeout_seconds": float(timeout),
                    "stdout_tail": _tail(stdout),
                    "stderr_tail": _tail(stderr),
                    "evidence_sha256": digest}
        return {"exit_code": exit_code, "stdout": stdout,
                "stderr": stderr, "evidence_sha256": digest}

    def _ffuf(self, args: dict[str, Any],
               context: dict[str, Any] | None = None) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        if not url:
            return {"error": "url_required", "tool": "ffuf"}
        if "FUZZ" not in url:
            return {"error": "fuzz_keyword_required", "tool": "ffuf",
                    "message": "ffuf URL must contain the FUZZ keyword"}
        denial = self._external_target_ok("ffuf", url)
        if denial is not None:
            return denial
        wordlist, wordlist_error = self._external_wordlist(args.get("wordlist"))
        if wordlist_error is not None:
            return {**wordlist_error, "tool": "ffuf"}
        assert wordlist is not None
        binary = find_binary("ffuf")
        if binary is None:
            return {"error": "tool_unavailable", "tool": "ffuf",
                    "message": "ffuf binary was not found on PATH"}
        method = str(args.get("method") or "GET").upper()
        if not re.fullmatch(r"[A-Z]{1,10}", method):
            return {"error": "invalid_method", "tool": "ffuf"}
        raw_headers = args.get("headers") or {}
        protected = self._external_protected_headers()
        protected_lower = {key.lower() for key in protected}
        headers: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                name = str(key)
                if not _HEADER_TOKEN_RE.fullmatch(name):
                    return {"error": "invalid_header_name", "tool": "ffuf",
                            "header": name[:100]}
                if name.lower() in protected_lower:
                    continue
                text = str(value)
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
                    return {"error": "invalid_header_value", "tool": "ffuf",
                            "header": name[:100]}
                headers[name] = text
        headers.update(protected)
        path_denial = self._validate_ffuf_wordlist_paths(url, method, wordlist)
        if path_denial is not None:
            return path_denial
        match_codes = str(args.get("match_codes") or "").strip()
        if match_codes and not _MATCH_CODES_RE.fullmatch(match_codes):
            return {"error": "invalid_match_codes", "tool": "ffuf"}
        try:
            threads = int(args.get("threads") or 10)
            timeout = float(args.get("timeout") or 10)
            max_time = int(args.get("max_time") or 60)
        except (TypeError, ValueError):
            return {"error": "invalid_arguments", "tool": "ffuf"}
        threads = max(1, min(threads, MAX_FFUF_THREADS))
        timeout = max(1.0, min(timeout, 120.0))
        max_time = max(1, min(max_time, MAX_FFUF_TIME))
        command = build_ffuf_command(
            binary, url, wordlist, method=method, headers=headers,
            match_codes=match_codes, threads=threads, timeout=timeout,
            max_time=max_time)
        raw = self._run_external(
            "ffuf", command, timeout=float(max_time) + 15.0, context=context)
        if raw.get("error"):
            return raw
        results = parse_ffuf_output(raw.get("stdout", ""))
        return {
            "tool": "ffuf", "exit_code": raw.get("exit_code"),
            "command": [part.replace(str(self.workspace), "<workspace>")
                        for part in command],
            "result_count": len(results), "results": results,
            "stdout_tail": _tail(raw.get("stdout", "")),
            "stderr_tail": _tail(raw.get("stderr", "")),
            "evidence_sha256": raw.get("evidence_sha256", ""),
        }

    def _sqlmap(self, args: dict[str, Any],
                context: dict[str, Any] | None = None) -> dict[str, Any]:
        url = str(args.get("url") or "").strip()
        if not url:
            return {"error": "url_required", "tool": "sqlmap"}
        denial = self._external_target_ok("sqlmap", url)
        if denial is not None:
            return denial
        binary = find_binary("sqlmap")
        if binary is None:
            return {"error": "tool_unavailable", "tool": "sqlmap",
                    "message": "sqlmap binary was not found on PATH "
                               "(install sqlmap or add it to PATH)"}
        tamper = str(args.get("tamper") or "").strip()
        if tamper and not _TAMPER_RE.fullmatch(tamper):
            return {"error": "invalid_tamper", "tool": "sqlmap",
                    "message": "tamper must be a comma-separated list of "
                               "tamper script names"}
        technique = str(args.get("technique") or "").strip().upper()
        if technique and not _TECHNIQUE_RE.fullmatch(technique):
            return {"error": "invalid_technique", "tool": "sqlmap",
                    "message": "technique must use letters B,E,U,S,T,Q"}
        try:
            level = int(args.get("level") or 1)
            risk = int(args.get("risk") or 1)
            timeout = float(args.get("timeout") or 15)
            proc_timeout = float(args.get("proc_timeout") or 300)
        except (TypeError, ValueError):
            return {"error": "invalid_arguments", "tool": "sqlmap"}
        level = max(1, min(level, MAX_SQLMAP_LEVEL))
        risk = max(1, min(risk, MAX_SQLMAP_RISK))
        timeout = max(1.0, min(timeout, 120.0))
        proc_timeout = max(10.0, min(proc_timeout, 3600.0))
        data = str(args.get("data") or "")
        if len(data) > MAX_SQLMAP_DATA_CHARS:
            return {"error": "data_too_large", "tool": "sqlmap",
                    "max_chars": MAX_SQLMAP_DATA_CHARS}
        output_dir = self.workspace / "sqlmap-output"
        if output_dir.is_symlink():
            return {"error": "invalid_output_dir", "tool": "sqlmap",
                    "message": "sqlmap output directory must not be a symlink"}
        output_dir.mkdir(parents=True, exist_ok=True)
        command = build_sqlmap_command(
            binary, url, output_dir=output_dir, tamper=tamper, level=level,
            risk=risk, technique=technique, timeout=timeout, data=data,
            headers=self._external_protected_headers())
        raw = self._run_external(
            "sqlmap", command, timeout=proc_timeout, context=context)
        if raw.get("error"):
            return raw
        findings = parse_sqlmap_output(raw.get("stdout", ""))
        return {
            "tool": "sqlmap", "exit_code": raw.get("exit_code"),
            "command": [part.replace(str(self.workspace), "<workspace>")
                        for part in command],
            "finding_count": len(findings), "findings": findings,
            "stdout_tail": _tail(raw.get("stdout", "")),
            "stderr_tail": _tail(raw.get("stderr", "")),
            "evidence_sha256": raw.get("evidence_sha256", ""),
        }
