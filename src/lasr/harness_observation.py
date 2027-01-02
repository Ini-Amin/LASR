"""LASR-performed HTTP observation for the external-agent harness.

The worker asks LASR to observe an HTTP exchange (GET, HEAD, POST, PUT,
PATCH, DELETE, OPTIONS) inside the frozen run scope, the narrower intent
scope, and the network guard. Worker-uploaded bytes never gain this
provenance.

Key properties:
- Supports request bodies (``body``, ``json_body``, ``body_base64``) and
  stateful per-session cookie jars (``session_id``) for authenticated
  multi-step flows (login -> CSRF/MFA -> mutating action) without ever
  storing raw secrets in evidence or events.
- Sensitive request/response headers and query values remain ``[REDACTED]``,
  while deterministic run-salted ``auth_fingerprints`` and optional
  ``identity_label`` prove cryptographically when two observations used
  distinct credentials (e.g. User A vs User B).
- Caller ``User-Agent`` is honored instead of silently dropped; optional
  program identification headers can be configured via
  ``LASR_HARNESS_IDENTIFY_HEADERS``.
- Strict port pinning: scheme-pinned entries (``https://host``) pin their
  default port (443/80), bare non-loopback hosts default to standard web
  ports (80/443), and explicit ``:port`` or ``:*`` widens ports explicitly.
- Supports opt-in operator proxy (``proxy_url`` or ``LASR_HARNESS_PROXY``,
  including HTTP/HTTPS/SOCKS5) and bounded retry/backoff on 429/503.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import http.client
import http.cookiejar
import json
import os
import posixpath
import re
import secrets
import ssl
from pathlib import Path
import time
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import unquote
from typing import Any

from .network_guard import GuardedHTTPHandler, GuardedHTTPSHandler, \
    NetworkBlockedError, NetworkGuard
from .proxy import ForcedProxyHandler
from .roe import _host_matches
from .secret_hygiene import redact_value
from .socks_proxy import Socks5HTTPHandler, Socks5HTTPSHandler
from .url_policy import AmbiguousURLError, StrictURL, parse_strict_url

OBSERVATION_TOOL = "harness_http_observation"
ALLOWED_METHODS = frozenset({
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
})
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_USER_AGENT = "LASR-harness/0.1 (authorized security research)"
IDENTIFICATION_HEADERS = {
    "User-Agent": DEFAULT_USER_AGENT,
    "X-LASR-Observation": "harness-http-observation",
}
SENSITIVE_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-access-token",
    "x-session-token", "x-csrf-token", "x-xsrf-token",
}
SENSITIVE_QUERY_KEYS = {
    "access_token", "api_key", "apikey", "auth", "authorization",
    "key", "password", "secret", "session", "token",
}
_FORBIDDEN_REQUEST_HEADERS = {
    "host", "content-length", "connection", "transfer-encoding",
    "proxy-connection",
}
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 1_048_576
MAX_REQUEST_BODY_BYTES = 262_144
MAX_REDIRECTS = 5
MAX_RETRIES = 5
RETRYABLE_STATUSES = frozenset({429, 503})
_SESSION_JAR_LIMIT = 64


class ObservationError(ValueError):
    """Validation/transport error for an observation request."""


class ObservationScopeError(ObservationError):
    """URL or redirect is outside frozen run/intent scope."""


def _cookie_to_snapshot(cookie: http.cookiejar.Cookie) -> dict[str, Any]:
    """Serialize a cookiejar Cookie to a JSON-safe dict for session persistence."""
    return {
        "name": str(cookie.name),
        "value": str(cookie.value),
        "domain": str(cookie.domain),
        "path": str(cookie.path or "/"),
        "secure": bool(cookie.secure),
        "expires": cookie.expires,
        "http_only": bool(cookie.has_nonstandard_attr("HttpOnly")),
    }


def _cookie_from_snapshot(item: Any) -> http.cookiejar.Cookie | None:
    """Rebuild a cookiejar Cookie from a persisted snapshot dict."""
    if not isinstance(item, dict):
        return None
    name = str(item.get("name") or "")
    domain = str(item.get("domain") or "")
    if not name or not domain:
        return None
    raw_exp = item.get("expires")
    exp_int = (
        int(raw_exp)
        if isinstance(raw_exp, (int, float)) and not isinstance(raw_exp, bool)
        and raw_exp > 0 else None
    )
    rest = {"HttpOnly": ""} if item.get("http_only") else {}
    return http.cookiejar.Cookie(
        version=0,
        name=name,
        value=str(item.get("value") or ""),
        port=None,
        port_specified=False,
        domain=domain,
        domain_specified=bool(domain),
        domain_initial_dot=domain.startswith("."),
        path=str(item.get("path") or "/"),
        path_specified=True,
        secure=bool(item.get("secure", False)),
        expires=exp_int,
        discard=exp_int is None,
        comment=None,
        comment_url=None,
        rest=rest,
    )


class _PersistingCookieJar(http.cookiejar.CookieJar):
    """CookieJar that mirrors Set-Cookie/clear mutations to SessionJarStore."""

    def __init__(self, store: "SessionJarStore", run_id: str, session_id: str) -> None:
        super().__init__()
        self._session_store = store
        self._run_id = run_id
        self._session_id = session_id
        self._suppress_persist = 0

    def extract_cookies(self, response: Any, request: Any) -> None:
        # One write per response instead of one per Set-Cookie header.
        self._suppress_persist += 1
        try:
            super().extract_cookies(response, request)
        finally:
            self._suppress_persist -= 1
        self._session_store._persist_jar(self._run_id, self._session_id, self)

    def set_cookie(self, cookie: http.cookiejar.Cookie) -> None:
        super().set_cookie(cookie)
        if not self._suppress_persist:
            self._session_store._persist_jar(self._run_id, self._session_id, self)

    def clear(self, domain: Any = None, path: Any = None, name: Any = None) -> None:
        super().clear(domain, path, name)
        if not self._suppress_persist:
            self._session_store._persist_jar(self._run_id, self._session_id, self)


class SessionJarStore:
    """Per-(run_id, session_id) cookie jars for harness flows.

    Jars are cached in memory. When a ``persistence`` backend is attached
    (methods ``load(run_id, session_id) -> list[dict] | None``,
    ``save(run_id, session_id, cookies: list[dict])`` and
    ``clear(run_id, session_id | None)``), a jar is restored the first time it
    is requested in a new process and written back whenever the target sets
    or clears cookies. ``clear=True`` empties both the in-memory and the
    persisted jar, so ``clear_session`` keeps meaning a fresh cookie context
    in every later process.
    """

    def __init__(self, *, max_sessions: int = _SESSION_JAR_LIMIT,
                 persistence: Any = None):
        self._max_sessions = max(1, int(max_sessions))
        self._persistence = persistence
        self._jars: dict[tuple[str, str], http.cookiejar.CookieJar] = {}

    def _persist_jar(self, run_id: str, session_id: str,
                     jar: http.cookiejar.CookieJar) -> None:
        if self._persistence is None:
            return
        try:
            snapshot = [_cookie_to_snapshot(cookie) for cookie in jar]
            self._persistence.save(run_id, session_id, snapshot)
        except Exception:
            # Durability is best-effort: an unwritable side-store must never
            # fail an observation that is already in flight.
            return

    def _restore_jar(self, run_id: str, session_id: str,
                     jar: _PersistingCookieJar) -> None:
        if self._persistence is None:
            return
        try:
            items = self._persistence.load(run_id, session_id)
        except Exception:
            return
        if not items:
            return
        jar._suppress_persist += 1
        try:
            for item in items:
                cookie = _cookie_from_snapshot(item)
                if cookie is not None:
                    http.cookiejar.CookieJar.set_cookie(jar, cookie)
        finally:
            jar._suppress_persist -= 1

    def get(self, run_id: str, session_id: str,
            *, clear: bool = False) -> http.cookiejar.CookieJar:
        key = (str(run_id), str(session_id))
        if clear or key not in self._jars:
            if len(self._jars) >= self._max_sessions and key not in self._jars:
                oldest = next(iter(self._jars))
                del self._jars[oldest]
            jar = _PersistingCookieJar(self, key[0], key[1])
            self._jars[key] = jar
            if clear:
                self._persist_jar(key[0], key[1], jar)
            else:
                self._restore_jar(key[0], key[1], jar)
        return self._jars[key]

    def save(self, run_id: str, session_id: str) -> None:
        """Write the current in-memory jar for (run_id, session_id) to persistence."""
        key = (str(run_id), str(session_id))
        jar = self._jars.get(key)
        if jar is not None:
            self._persist_jar(key[0], key[1], jar)

    def clear(self, run_id: str, session_id: str | None = None) -> None:
        if session_id is None:
            for key in [k for k in self._jars if k[0] == str(run_id)]:
                del self._jars[key]
            if self._persistence is not None:
                try:
                    self._persistence.clear(str(run_id), None)
                except Exception:
                    pass
        else:
            self._jars.pop((str(run_id), str(session_id)), None)
            if self._persistence is not None:
                try:
                    self._persistence.clear(str(run_id), str(session_id))
                except Exception:
                    pass


def _host_port(entry_host: str) -> tuple[str, int | str | None]:
    """Parse ``host``, ``host:port``, ``host:*``, or ``[ipv6]:port``."""
    host = entry_host.strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        name, _, tail = host[1:].partition("]")
        if tail == ":*":
            return name, "*"
        if tail.startswith(":") and tail[1:].isdigit():
            return name, int(tail[1:])
        return name, None
    if host.count(":") == 1:
        name, _, tail = host.rpartition(":")
        if tail == "*":
            return name, "*"
        if tail.isdigit():
            return name, int(tail)
    return host, None


def _path_within(path: str, prefix: str) -> bool:
    base = prefix.rstrip("/") or "/"
    return base == "/" or path == base or path.startswith(base + "/")


def _port_allowed(effective_port: int, *, entry_scheme: str,
                  scope_host: str, scope_port: int | str | None) -> bool:
    """Enforce strict port pinning on scope entries.

    - ``host:port`` / ``scheme://host:port`` pins that exact port.
    - ``host:*`` / ``scheme://host:*`` explicitly authorizes any port.
    - ``https://host`` pins 443; ``http://host`` pins 80.
    - Bare non-loopback ``host`` / ``*.host`` pins standard web ports (80, 443).
    - Bare loopback ``127.0.0.1`` / ``localhost`` / ``::1`` permits ephemeral
      local test ports.
    """
    if scope_port == "*":
        return True
    if isinstance(scope_port, int):
        return scope_port == effective_port
    if entry_scheme == "https":
        return effective_port == 443
    if entry_scheme == "http":
        return effective_port == 80
    if scope_host in _LOOPBACK_HOSTS:
        return True
    return effective_port in (80, 443)


def _traversal_tolerant_paths(
    paths: tuple[str, ...], normalize_scope_path: Any,
) -> set[str] | None:
    """Normalize URL paths for an opt-in path-traversal test run.

    Dot-segment paths are normally rejected outright (``normalize_scope_path``
    raises). In an ``allow_traversal_tests`` run they are accepted only when
    both the dot-resolved form and the dot-stripped form stay inside the
    frozen scope path, so a traversal probe cannot reach outside it.
    """
    out: set[str] = set()
    for path in paths:
        try:
            out.add(normalize_scope_path(path))
            continue
        except Exception:
            pass
        decoded = path or "/"
        for _ in range(4):
            expanded = unquote(decoded)
            if expanded == decoded:
                break
            decoded = expanded
        if "\\" in decoded or any(ord(c) < 32 for c in decoded):
            return None
        base = decoded if decoded.startswith("/") else "/" + decoded
        out.add(posixpath.normpath(base))
        stripped = "/" + "/".join(
            seg for seg in base.split("/") if seg not in ("", ".", ".."))
        out.add(posixpath.normpath(stripped))
    return out


def url_within_scope(parsed: StrictURL, scope: list[str],
                     parse_scope_entry: Any,
                     normalize_scope_path: Any,
                     *, allow_unusual_paths: bool = False) -> bool:
    """Check scheme/host/port/path against frozen scope entries.

    ``allow_unusual_paths`` is only for runs created with
    ``allow_traversal_tests``: dot-segment paths such as ``/a/../b`` or
    ``..%2f`` are then tolerated as long as every normalized form stays
    within the frozen scope path.
    """
    effective_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        normalized_paths = {
            normalize_scope_path(path) for path in parsed.normalized_paths}
    except Exception:
        if not allow_unusual_paths:
            return False
        tolerated = _traversal_tolerant_paths(
            parsed.normalized_paths, normalize_scope_path)
        if tolerated is None:
            return False
        normalized_paths = tolerated
    for raw in scope:
        entry = parse_scope_entry(raw)
        if entry["kind"] != "host":
            continue
        if entry["scheme"] and entry["scheme"] != parsed.scheme:
            continue
        scope_host, scope_port = _host_port(entry["host"])
        if not _port_allowed(effective_port, entry_scheme=entry["scheme"],
                             scope_host=scope_host, scope_port=scope_port):
            continue
        if not _host_matches(parsed.host, scope_host):
            continue
        if all(_path_within(path, entry["path"])
               for path in normalized_paths):
            return True
    return False


def explicit_scope_hosts(scope: list[str], parse_scope_entry: Any) -> set[str]:
    hosts: set[str] = set()
    for raw in scope:
        entry = parse_scope_entry(raw)
        if entry["kind"] == "host" and not entry["host"].startswith("*."):
            host, _port = _host_port(entry["host"])
            hosts.add(host)
    return hosts


class _ExplicitScope:
    """NetworkGuard scope view: only exact hosts frozen in both scopes."""

    def __init__(self, hosts: set[str]):
        self.hosts = hosts

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return tuple(sorted(self.hosts))

    def allows(self, host: str | None) -> bool:
        return str(host or "").strip().lower().rstrip(".") in self.hosts


class _BrowserScopeView:
    """Wildcard-aware host scope view for BrowserTool shared across a run.

    Preserves NetworkGuard SSRF safety because ``_host_matches`` never matches
    literal private IPs or ``localhost`` against wildcard patterns.
    """

    def __init__(self, scope: list[str], parse_scope_entry: Any):
        patterns: set[str] = set()
        for raw in scope:
            entry = parse_scope_entry(raw)
            if entry["kind"] == "host":
                host, _port = _host_port(entry["host"])
                if host:
                    patterns.add(host)
        self._patterns = tuple(sorted(patterns))

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return self._patterns

    def allows(self, host: str | None) -> bool:
        norm = str(host or "").strip().lower().rstrip(".")
        if not norm:
            return False
        return any(_host_matches(norm, pattern) for pattern in self._patterns)


_SENSITIVE_QUERY_MARKERS = (
    "token", "secret", "password", "passwd", "api_key", "apikey",
    "auth", "session", "key", "credential", "cookie", "signature",
)
_SENSITIVE_HEADER_MARKERS = (
    "token", "secret", "password", "passwd", "api_key", "apikey",
    "auth", "session", "key", "credential", "cookie", "signature",
)


def _is_sensitive_query_key(name: str) -> bool:
    lowered = str(name or "").lower()
    return lowered in SENSITIVE_QUERY_KEYS or any(
        marker in lowered for marker in _SENSITIVE_QUERY_MARKERS)


def _read_bounded(response: Any, max_bytes: int,
                  deadline: float) -> tuple[bytes, bool]:
    """Read response body under an absolute deadline and byte cap."""
    chunks = bytearray()
    limit = max_bytes + 1
    while len(chunks) < limit:
        if time.monotonic() >= deadline:
            raise ObservationError("observation timed out")
        chunk = response.read(min(4096, limit - len(chunks)))
        if not chunk:
            break
        chunks.extend(chunk)
    raw = bytes(chunks[:max_bytes + 1])
    return raw, len(chunks) > max_bytes


def _redact_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query = urllib.parse.urlencode([
        (key, "[REDACTED]" if _is_sensitive_query_key(key) else value)
        for key, value in pairs])
    return urllib.parse.urlunsplit(
        (parsed.scheme, netloc, parsed.path, query, ""))


# Response headers that are security-relevant but never secrets. They must
# stay readable in stored evidence (the earlier blanket marker match, e.g.
# "auth" inside www-authenticate, hid them and blocked OAuth/WAF analysis).
_NON_SECRET_POLICY_HEADERS = frozenset({
    "access-control-allow-credentials",
    "cross-origin-opener-policy",
    "cross-origin-embedder-policy",
    "cross-origin-resource-policy",
    "content-security-policy",
    "strict-transport-security",
    # OAuth / auth challenge
    "www-authenticate",
    "proxy-authenticate",
    # Request tracing / hop-by-hop metadata
    "server", "via", "alt-svc", "x-request-id", "x-correlation-id",
    "x-amzn-requestid", "x-amzn-errortype", "x-amzn-waf-action",
    "x-amz-request-id", "x-amz-cf-id", "x-amz-cf-pop",
    # WAF / CDN fingerprints (non-protocol identifiers)
    "cf-ray", "cf-mitigated", "cf-cache-status", "x-sucuri-id",
    "x-sucuri-block", "x-datadome", "x-dd-b", "datadome",
    "x-iinfo", "x-cdn", "x-akamai-transformed", "akamai-grn",
    # Rate limiting / caching semantics (not credential material)
    "retry-after", "ratelimit-limit", "ratelimit-remaining",
    "ratelimit-reset", "x-ratelimit-limit", "x-ratelimit-remaining",
    "x-ratelimit-reset", "x-cache", "x-cache-hits", "age",
    # Browser security policy
    "x-frame-options", "x-content-type-options", "x-xss-protection",
    "referrer-policy", "permissions-policy",
    # MCP session pinning header (opaque id used by MCP boundary auditor)
    "mcp-session-id", "mcp-protocol-version",
})


def _is_sensitive_header(name: str) -> bool:
    lowered = str(name or "").lower()
    if lowered in _NON_SECRET_POLICY_HEADERS:
        return False
    return lowered in SENSITIVE_HEADERS or any(
        marker in lowered for marker in _SENSITIVE_HEADER_MARKERS)


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: ("[REDACTED]" if _is_sensitive_header(name) else value)
        for name, value in sorted(headers.items())
    }


def _resolve_operator_identify_headers(
    env: dict[str, str] | Any | None = None,
) -> dict[str, str] | None:
    """Parse optional ``LASR_HARNESS_IDENTIFY_HEADERS`` env override.

    Accepts a JSON object (e.g. ``{"X-Bug-Bounty":"handle"}`` or ``{}``) or
    semicolon-separated ``Name: Value`` pairs. Returns ``None`` when unset.
    """
    source = os.environ if env is None else env
    raw = source.get("LASR_HARNESS_IDENTIFY_HEADERS")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return {}
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ObservationError(
                f"invalid LASR_HARNESS_IDENTIFY_HEADERS JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ObservationError(
                "LASR_HARNESS_IDENTIFY_HEADERS JSON must be an object")
        return {str(k): str(v) for k, v in parsed.items()}
    result: dict[str, str] = {}
    for item in text.split(";"):
        part = item.strip()
        if not part:
            continue
        if ":" not in part:
            raise ObservationError(
                "LASR_HARNESS_IDENTIFY_HEADERS entries must be 'Name: Value'")
        name, _, value = part.partition(":")
        result[name.strip()] = value.strip()
    return result


def validate_headers(headers: dict[str, Any] | None, *,
                     allow_host_override: bool = False) -> dict[str, str]:
    """Validate caller headers without silently discarding User-Agent.

    ``Host`` is normally forbidden. Callers doing origin/ALB checks may opt in
    with ``allow_host_override=True``; scope checks still apply to the URL, so
    the header override can not reach an out-of-scope authority.
    """
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise ObservationError("headers must be an object")
    if len(headers) > 32:
        raise ObservationError("headers must contain at most 32 entries")
    result: dict[str, str] = {}
    seen: set[str] = set()
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not _HEADER_NAME_RE.match(raw_name):
            raise ObservationError(f"invalid header name: {raw_name!r}")
        lowered = raw_name.lower()
        if lowered in seen:
            raise ObservationError(f"duplicate header: {raw_name}")
        seen.add(lowered)
        if lowered in _FORBIDDEN_REQUEST_HEADERS and not (
                allow_host_override and lowered == "host"):
            raise ObservationError(f"header is not allowed: {raw_name}")
        if not isinstance(raw_value, str) or len(raw_value) > 8192 \
                or any(ord(c) < 32 or ord(c) == 127 for c in raw_value):
            raise ObservationError(f"invalid header value for {raw_name}")
        result[raw_name] = raw_value
    return result


def _redact_body_obj(value: Any) -> Any:
    """Redact sensitive JSON keys (password, token, secret, etc.) recursively."""
    if isinstance(value, dict):
        return {
            str(k): (
                "[REDACTED]" if _is_sensitive_query_key(str(k))
                else _redact_body_obj(v)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_body_obj(item) for item in value]
    return value


def build_multipart_body(
    multipart: dict[str, Any],
) -> tuple[bytes, str, dict[str, Any]]:
    """Encode ``multipart/form-data`` from ``{fields?, files?}`` safely."""
    if not isinstance(multipart, dict):
        raise ObservationError("multipart must be an object with fields and/or files")
    boundary = f"----lasrBoundary{secrets.token_hex(12)}"
    buf = bytearray()
    summary_fields: list[str] = []
    summary_files: list[dict[str, Any]] = []

    fields = multipart.get("fields") or {}
    if not isinstance(fields, dict):
        raise ObservationError("multipart.fields must be an object")
    for name, value in fields.items():
        clean_name = str(name).replace('"', "").replace("\r", "").replace("\n", "")
        val_bytes = str(value).encode("utf-8")
        buf.extend(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{clean_name}"\r\n\r\n'.encode("utf-8")
        )
        buf.extend(val_bytes)
        buf.extend(b"\r\n")
        summary_fields.append(clean_name)

    files = multipart.get("files") or []
    if not isinstance(files, list):
        raise ObservationError("multipart.files must be a list")
    for item in files:
        if not isinstance(item, dict):
            raise ObservationError("each multipart.files entry must be an object")
        f_name = str(item.get("name") or "file").replace('"', "").replace("\r", "").replace("\n", "")
        filename = str(item.get("filename") or "upload.bin").replace('"', "").replace("\r", "").replace("\n", "")
        ctype = str(item.get("content_type") or "application/octet-stream").replace("\r", "").replace("\n", "")
        if item.get("content_base64") is not None:
            try:
                f_bytes = base64.b64decode(str(item["content_base64"]), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ObservationError("multipart file content_base64 is invalid") from exc
        elif item.get("content_text") is not None:
            f_bytes = str(item["content_text"]).encode("utf-8")
        else:
            raise ObservationError("multipart file requires content_text or content_base64")
        buf.extend(
            (
                f'--{boundary}\r\n'
                f'Content-Disposition: form-data; name="{f_name}"; filename="{filename}"\r\n'
                f'Content-Type: {ctype}\r\n\r\n'
            ).encode("utf-8")
        )
        buf.extend(f_bytes)
        buf.extend(b"\r\n")
        summary_files.append({
            "name": f_name, "filename": filename,
            "content_type": ctype, "bytes": len(f_bytes),
        })

    if not summary_fields and not summary_files:
        raise ObservationError("multipart requires at least one field or file")
    buf.extend(f"--{boundary}--\r\n".encode("ascii"))
    return (
        bytes(buf),
        f"multipart/form-data; boundary={boundary}",
        {"multipart_fields": summary_fields, "multipart_files": summary_files},
    )


def _prepare_request_body(
    *, body: str | None = None, json_body: Any = None,
    body_base64: str | None = None,
    multipart: dict[str, Any] | None = None,
    headers: dict[str, str],
) -> tuple[bytes | None, dict[str, str], dict[str, Any] | None]:
    """Encode optional request body and return safe redacted summary metadata."""
    provided = sum(1 for item in (body, json_body, body_base64, multipart)
                   if item is not None)
    if provided > 1:
        raise ObservationError(
            "provide at most one of body, json_body, body_base64, or multipart")
    out_headers = dict(headers)
    raw_bytes: bytes | None = None
    redacted_preview: Any = None
    if multipart is not None:
        raw_bytes, mp_ctype, redacted_preview = build_multipart_body(multipart)
        for existing_k in [k for k in out_headers if k.lower() == "content-type"]:
            del out_headers[existing_k]
        out_headers["Content-Type"] = mp_ctype
    elif json_body is not None:
        raw_text = json.dumps(json_body, separators=(",", ":"),
                              ensure_ascii=False)
        raw_bytes = raw_text.encode("utf-8")
        if not any(k.lower() == "content-type" for k in out_headers):
            out_headers["Content-Type"] = "application/json"
        redacted_preview = redact_value(_redact_body_obj(json_body))
    elif body is not None:
        if not isinstance(body, str):
            raise ObservationError("body must be a string")
        raw_bytes = body.encode("utf-8")
        try:
            parsed_json = json.loads(body)
            redacted_preview = redact_value(_redact_body_obj(parsed_json))
        except Exception:
            redacted_preview = str(redact_value(body[:512]))
    elif body_base64 is not None:
        if not isinstance(body_base64, str):
            raise ObservationError("body_base64 must be a base64 string")
        try:
            raw_bytes = base64.b64decode(body_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ObservationError(
                "body_base64 is not valid base64") from exc
        redacted_preview = f"<binary {len(raw_bytes)} bytes>"
    if raw_bytes is None:
        return None, out_headers, None
    if len(raw_bytes) > MAX_REQUEST_BODY_BYTES:
        raise ObservationError(
            f"request body exceeds {MAX_REQUEST_BODY_BYTES} bytes")
    preview_text = (
        json.dumps(redacted_preview, sort_keys=True, ensure_ascii=False)[:512]
        if not isinstance(redacted_preview, str)
        else redacted_preview[:512]
    )
    meta = {
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "byte_length": len(raw_bytes),
        "preview": preview_text,
    }
    return raw_bytes, out_headers, meta


def _compute_auth_fingerprints(
    headers: dict[str, str], *, salt: str,
    cookie_jar: http.cookiejar.CookieJar | None = None,
) -> dict[str, str]:
    """Compute non-secret run-salted HMAC fingerprints for auth headers/cookies.

    Allows proving cryptographically that two observations used distinct
    credentials while keeping all raw header/cookie values redacted.
    """
    fps: dict[str, str] = {}
    key = str(salt or "lasr-observation-fp").encode("utf-8")
    for name, value in sorted(headers.items()):
        lowered = name.lower()
        if _is_sensitive_header(lowered) and value:
            digest = hmac.new(
                key, f"hdr:{lowered}:{value}".encode("utf-8"),
                hashlib.sha256).hexdigest()[:16]
            fps[lowered] = f"fp:{digest}"
    if cookie_jar is not None:
        jar_pairs = sorted(
            (c.domain, c.path, c.name, c.value or "")
            for c in cookie_jar
        )
        if jar_pairs:
            canonical = json.dumps(jar_pairs, separators=(",", ":")).encode()
            digest = hmac.new(key, b"jar:" + canonical,
                              hashlib.sha256).hexdigest()[:16]
            fps["session_cookies"] = f"fp:{digest}"
    return fps


def _resolve_proxy_url(proxy_url: str | None) -> str | None:
    raw = proxy_url if proxy_url is not None else os.environ.get(
        "LASR_HARNESS_PROXY", "")
    text = str(raw or "").strip()
    if not text:
        return None
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme.lower() not in (
            "http", "https", "socks5", "socks5h", "socks4", "socks4a"):
        raise ObservationError(
            f"unsupported harness proxy scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ObservationError("harness proxy URL requires a host")
    return text


def _build_opener(
    *, guard: NetworkGuard, guard_scope: Any, proxy_url: str | None,
    cookie_jar: http.cookiejar.CookieJar | None,
    tls_context: ssl.SSLContext | None = None,
) -> urllib.request.OpenerDirector:
    handlers: list[Any] = []
    if proxy_url:
        if urllib.parse.urlsplit(proxy_url).scheme.lower().startswith("socks"):
            handlers.extend([
                urllib.request.ProxyHandler({}),
                Socks5HTTPHandler(proxy_url),
                Socks5HTTPSHandler(proxy_url),
            ])
        else:
            handlers.append(ForcedProxyHandler(proxy_url))
    else:
        handlers.extend([
            urllib.request.ProxyHandler({}),
            GuardedHTTPHandler(guard, guard_scope),
            GuardedHTTPSHandler(guard, guard_scope, context=tls_context),
        ])
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    handlers.append(_NoRedirect())
    return urllib.request.build_opener(*handlers)


def _close_opener(opener: urllib.request.OpenerDirector) -> None:
    handlers = getattr(opener, "handlers", None)
    if isinstance(handlers, list):
        for handler in handlers:
            if hasattr(handler, "parent"):
                handler.parent = None
        handlers.clear()


def request_fingerprint(*, method: str, url: str, kind: str,
                        headers: dict[str, str], timeout: float,
                        max_bytes: int, claim_token: str,
                        body_sha256: str = "",
                        session_id: str = "",
                        identity_label: str = "",
                        follow_redirects: bool = True,
                        include_lasr_headers: bool = True,
                        proxy_url: str = "") -> str:
    """HMAC identity so sensitive header/body values are never stored raw."""
    identity = {
        "method": method, "url": url, "kind": kind, "headers": headers,
        "timeout": timeout, "max_bytes": max_bytes,
        "body_sha256": body_sha256, "session_id": session_id,
        "identity_label": identity_label,
        "follow_redirects": follow_redirects,
        "include_lasr_headers": include_lasr_headers,
        "proxy_url": proxy_url,
    }
    canonical = json.dumps(identity, sort_keys=True,
                           separators=(",", ":")).encode()
    return hmac.new(claim_token.encode(), canonical,
                    hashlib.sha256).hexdigest()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: ANN001
        return None


def _compose_send_headers(
    current_headers: dict[str, str], *, include_lasr_headers: bool,
    tls_impersonate: str | None = None,
) -> dict[str, str]:
    """Build outbound headers without silently overwriting caller User-Agent."""
    send: dict[str, str] = {}
    op_headers = _resolve_operator_identify_headers()
    if op_headers is not None:
        send.update(op_headers)
    elif include_lasr_headers:
        send["X-LASR-Observation"] = IDENTIFICATION_HEADERS["X-LASR-Observation"]
    has_ua = any(k.lower() == "user-agent" for k in current_headers) or any(
        k.lower() == "user-agent" for k in send)
    if not has_ua:
        env_ua = str(os.environ.get("LASR_HARNESS_USER_AGENT") or "").strip()
        if env_ua:
            send["User-Agent"] = env_ua
        elif not tls_impersonate:
            send["User-Agent"] = DEFAULT_USER_AGENT
    # Caller headers apply cleanly; explicit empty X-LASR-Observation omits it.
    op_lower_map = {k.lower(): v for k, v in (op_headers or {}).items()}
    for name, value in current_headers.items():
        lowered = name.lower()
        if lowered in op_lower_map:
            if value == op_lower_map[lowered]:
                continue
            raise ObservationError(
                f"cannot override operator-pinned header: {name} "
                "(already pinned by LASR_HARNESS_IDENTIFY_HEADERS)")
        if lowered == "x-lasr-observation" and value == "":
            send.pop("X-LASR-Observation", None)
            continue
        # Remove any case-variant default before applying caller's header.
        for existing_key in [k for k in send if k.lower() == lowered]:
            del send[existing_key]
        send[name] = value
    return send


def _lab_tls_context(url: str, ca_file: str | None) -> ssl.SSLContext | None:
    """Trust one supplied local lab certificate only on HTTPS loopback.

    This deliberately is not an insecure-TLS switch: certificate chain and
    hostname checks remain enabled, and non-loopback destinations are rejected.
    """
    if not ca_file:
        return None
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme.lower() != "https" or not (
            host == "localhost" or host in {"127.0.0.1", "::1"}):
        raise ObservationError(
            "lab_tls_ca_file is restricted to HTTPS targets on loopback")
    path = Path(ca_file).resolve()
    if not path.is_file() or path.stat().st_size > 65_536:
        raise ObservationError("lab TLS trust file must exist and be at most 64 KiB")
    try:
        ctx = ssl.create_default_context(cafile=str(path))
    except (OSError, ssl.SSLError) as exc:
        raise ObservationError(f"invalid lab TLS trust file: {exc}") from exc
    if not ctx.check_hostname:
        raise ObservationError("lab TLS requires hostname validation")
    return ctx


def _detect_waf_block(
    status: int,
    response_headers: dict[str, str],
    body_text: str | None,
) -> dict[str, Any] | None:
    """Detect common edge WAF / bot-protection block responses for diagnostics."""
    if status not in (403, 406, 429, 503):
        return None
    low_hdrs = {k.lower(): str(v).lower() for k, v in response_headers.items()}
    server = low_hdrs.get("server", "")
    set_cookie = low_hdrs.get("set-cookie", "")
    sample = (body_text or "")[:4096].lower()

    vendor = ""
    if (
        "x-datadome" in low_hdrs
        or "x-dd-b" in low_hdrs
        or "datadome" in server
        or "datadome=" in set_cookie
        or "captcha-delivery.com" in sample
        or "datadome.co" in sample
    ):
        vendor = "datadome"
    elif (
        low_hdrs.get("cf-mitigated") == "challenge"
        or (
            "cloudflare" in server
            and (
                "cf-chl" in sample
                or "just a moment" in sample
                or "attention required! | cloudflare" in sample
                or "challenge-platform" in sample
            )
        )
    ):
        vendor = "cloudflare"
    elif (
        "x-amzn-waf-action" in low_hdrs
        or "awswaf" in sample
        or "aws-waf-token" in set_cookie
    ):
        vendor = "aws_waf"
    elif (
        "x-iinfo" in low_hdrs
        or "imperva" in low_hdrs.get("x-cdn", "")
        or "incapsula" in sample
        or "_incapsula_resource" in sample
    ):
        vendor = "imperva"
    elif (
        any(k.startswith("x-px-") for k in low_hdrs)
        or "perimeterx" in sample
        or "_pxhd=" in set_cookie
    ):
        vendor = "perimeterx"
    elif (
        ("akamai" in server or "akamaighost" in server)
        and ("access denied" in sample or "reference #" in sample)
    ):
        vendor = "akamai"

    if not vendor:
        return None
    return {
        "waf_blocked": True,
        "waf_vendor": vendor,
        "waf_hint": (
            f"Edge WAF/bot filter ({vendor}) returned HTTP {status}. "
            "Do not count this as an application-layer negative result. "
            "Retry with tls_impersonate='chrome' and include_lasr_headers=False "
            "(with a browser User-Agent if needed), or run TLS-bound/authenticated "
            "requests inside Camoufox via observe_browser(action='fetch') or "
            "observe_browser(action='run_flow')."
        ),
    }


def _retry_delay(attempt: int, retry_after: str | None,
                 remaining: float) -> float:
    if retry_after:
        try:
            parsed = float(retry_after.strip())
            if parsed >= 0:
                return min(parsed, max(0.0, remaining - 0.05), 5.0)
        except ValueError:
            pass
    base = min(0.25 * (2 ** attempt), 2.0)
    return min(base, max(0.0, remaining - 0.05))


def _retry_delay_with_jitter(
        attempt: int, retry_after: str | None, remaining: float, *,
        request_jitter_ms: Any = None,
        uniform: Any = None,
) -> tuple[float, float]:
    """Add bounded jitter to retries while honoring server wait directives."""
    from .pacing import draw_request_jitter_s

    delay = _retry_delay(attempt, retry_after, remaining)
    extra = 0.0
    if retry_after is None:
        extra = draw_request_jitter_s(request_jitter_ms, uniform=uniform)
        extra = min(extra, max(0.0, remaining - delay - 0.05))
    return delay + extra, extra


def perform_observation(
    *, method: str, url: str,
    headers: dict[str, str], timeout: float,
    max_bytes: int, run_scope: list[str],
    intent_scope: list[str], parse_scope_entry: Any,
    normalize_scope_path: Any,
    network_guard: NetworkGuard | None = None,
    body: str | None = None,
    json_body: Any = None,
    body_base64: str | None = None,
    multipart: dict[str, Any] | None = None,
    cookie_jar: http.cookiejar.CookieJar | None = None,
    session_id: str | None = None,
    identity_label: str | None = None,
    follow_redirects: bool = True,
    include_lasr_headers: bool = True,
    retries: int | None = None,
    proxy_url: str | None = None,
    tls_impersonate: str | None = None,
    chunked_body: bool = False,
    fingerprint_salt: str = "",
    allow_unusual_paths: bool = False,
    lab_tls_ca_file: str | None = None,
    _waf_diagnostic: bool = False,
    request_jitter_ms: int | float | None = None,
) -> dict[str, Any]:
    """Perform one bounded HTTP observation, validating every redirect hop."""
    from .kill_switch import assert_not_killed
    assert_not_killed("observe_http")
    method = str(method or "GET").upper()
    if method not in ALLOWED_METHODS:
        raise ObservationError(
            "observe_http method must be one of "
            + ", ".join(sorted(ALLOWED_METHODS)))
    if not (0 < timeout <= MAX_TIMEOUT_SECONDS):
        raise ObservationError(
            f"timeout must be > 0 and <= {MAX_TIMEOUT_SECONDS:g} seconds")
    if not (1 <= max_bytes <= MAX_RESPONSE_BYTES):
        raise ObservationError(
            f"max_bytes must be between 1 and {MAX_RESPONSE_BYTES}")
    if retries is None:
        max_retries = 2 if method in IDEMPOTENT_METHODS else 0
    else:
        if isinstance(retries, bool) or not isinstance(retries, int) \
                or not (0 <= retries <= MAX_RETRIES):
            raise ObservationError(
                f"retries must be an integer between 0 and {MAX_RETRIES}")
        max_retries = retries

    resolved_proxy = _resolve_proxy_url(proxy_url)
    tls_profile: str | None = None
    tls_fallback: str | None = None
    raw_tls = (
        tls_impersonate
        if tls_impersonate is not None
        else os.environ.get("LASR_HARNESS_TLS_IMPERSONATE")
    )
    if raw_tls and str(raw_tls).strip():
        from .tls_fingerprint import is_available as tls_is_available
        from .tls_fingerprint import normalize_impersonate
        try:
            tls_profile = normalize_impersonate(str(raw_tls))
        except ValueError as exc:
            raise ObservationError(str(exc)) from exc
        if tls_profile and not tls_is_available():
            tls_fallback = "curl_cffi_not_installed"
            tls_profile = None
    if chunked_body and tls_profile is None and tls_fallback:
        raise ObservationError(
            "chunked_body requires the fingerprint extra "
            "(pip install 'lasr-prototype[fingerprint]')")
    if chunked_body and tls_profile is None and not tls_fallback:
        # Chunked framing needs the curl_cffi transport (stdlib urllib
        # cannot stream chunked request bodies); default to the
        # firefox profile (Camoufox-consistent) unless env overrides.
        from .tls_fingerprint import is_available as _tls_avail
        from .tls_fingerprint import normalize_impersonate as _norm_tls
        if not _tls_avail():
            raise ObservationError(
                "chunked_body requires the fingerprint extra "
                "(pip install 'lasr-prototype[fingerprint]')")
        tls_profile = _norm_tls(
            os.environ.get("LASR_HARNESS_TLS_IMPERSONATE") or "firefox")
    payload_bytes, current_headers, body_meta = _prepare_request_body(
        body=body, json_body=json_body, body_base64=body_base64,
        multipart=multipart, headers=dict(headers))

    explicit_hosts = explicit_scope_hosts(run_scope, parse_scope_entry) \
        & explicit_scope_hosts(intent_scope, parse_scope_entry)
    guard_scope = _ExplicitScope(explicit_hosts)
    guard = network_guard or NetworkGuard()

    current_method = method
    current_url = url
    current_payload = payload_bytes
    redirect_chain: list[dict[str, Any]] = []
    retries_used = 0
    from .pacing import draw_request_jitter_s, resolve_request_jitter_ms
    try:
        initial_jitter_s = draw_request_jitter_s(request_jitter_ms)
        configured_max_ms = resolve_request_jitter_ms(request_jitter_ms)
    except ValueError as exc:
        raise ObservationError(str(exc)) from exc
    if initial_jitter_s > 0:
        assert_not_killed("observe_http.scope_validation")
    retry_jitter_s = 0.0
    started = time.monotonic()
    deadline = started + timeout

    for hop in range(MAX_REDIRECTS + 1):
        lab_tls_context = _lab_tls_context(current_url, lab_tls_ca_file)
        try:
            parsed = parse_strict_url(current_url)
        except AmbiguousURLError as exc:
            raise ObservationScopeError(f"invalid observation URL: {exc}") \
                from exc
        if not url_within_scope(parsed, run_scope, parse_scope_entry,
                                normalize_scope_path,
                                allow_unusual_paths=allow_unusual_paths):
            raise ObservationScopeError(
                "observation URL is outside frozen run scope: "
                + _redact_url(current_url))
        if not url_within_scope(parsed, intent_scope, parse_scope_entry,
                                normalize_scope_path,
                                allow_unusual_paths=allow_unusual_paths):
            raise ObservationScopeError(
                "observation URL is outside intent scope: "
                + _redact_url(current_url))
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        allowed, reason = guard.check(parsed.host, port, scope=guard_scope)
        if not allowed:
            raise ObservationScopeError(
                f"network guard blocked observation destination: {reason}")
        if hop == 0 and initial_jitter_s > 0:
            assert_not_killed("observe_http.request_jitter")
            time.sleep(initial_jitter_s)
            assert_not_killed("observe_http.request_jitter")
        send_headers = _compose_send_headers(
            current_headers,
            include_lasr_headers=include_lasr_headers,
            tls_impersonate=tls_profile,
        )
        auth_fps = _compute_auth_fingerprints(
            send_headers, salt=fingerprint_salt or parsed.host,
            cookie_jar=cookie_jar)

        status = 0
        response_headers: dict[str, str] = {}
        raw = b""
        truncated = False

        for attempt in range(max_retries + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ObservationError("observation timed out")
            if tls_profile is not None:
                from .tls_fingerprint import (
                    NetworkBlockedTransportError,
                    TransportError,
                    send_curl_cffi,
                )
                try:
                    cffi_res = send_curl_cffi(
                        method=current_method,
                        url=current_url,
                        headers=send_headers,
                        body=current_payload,
                        timeout=remaining,
                        max_bytes=max_bytes + 1,
                        follow_redirects=False,
                        profile=tls_profile,
                        proxy_url=resolved_proxy,
                        cookie_jar=cookie_jar,
                        host_allowed=guard_scope.allows,
                        network_guard=guard,
                        scope=guard_scope,
                        chunked=bool(chunked_body),
                    )
                    status = int(cffi_res["status"])
                    response_headers = dict(cffi_res.get("headers") or {})
                    raw = bytes(cffi_res.get("body") or b"")
                    truncated = bool(cffi_res.get("truncated")) or len(raw) > max_bytes
                except NetworkBlockedTransportError as exc:
                    raise ObservationScopeError(
                        f"network guard blocked observation destination: {exc.reason}"
                    ) from exc
                except TransportError as exc:
                    if attempt < max_retries and (deadline - time.monotonic()) > 0.1:
                        retries_used += 1
                        delay, jitter_s = _retry_delay_with_jitter(
                            attempt, None, deadline - time.monotonic(),
                            request_jitter_ms=request_jitter_ms)
                        retry_jitter_s += jitter_s
                        if delay > 0:
                            time.sleep(delay)
                        continue
                    raise ObservationError(
                        f"observation request failed: {exc}"
                    ) from exc
            else:
                request = urllib.request.Request(
                    current_url, data=current_payload,
                    headers=send_headers, method=current_method)
                opener = _build_opener(
                    guard=guard, guard_scope=guard_scope,
                    proxy_url=resolved_proxy, cookie_jar=cookie_jar,
                    tls_context=lab_tls_context)
                try:
                    try:
                        with opener.open(request, timeout=remaining) as response:
                            status = int(response.status)
                            response_headers = dict(response.headers.items())
                            raw, truncated = _read_bounded(
                                response, max_bytes, deadline)
                    except urllib.error.HTTPError as exc:
                        status = int(exc.code)
                        response_headers = (
                            dict(exc.headers.items()) if exc.headers else {})
                        if exc.fp is not None:
                            raw, truncated = _read_bounded(
                                exc.fp, max_bytes, deadline)
                        else:
                            raw, truncated = b"", False
                    except (urllib.error.URLError, TimeoutError, OSError,
                            http.client.HTTPException, ssl.SSLError) as exc:
                        blocked = getattr(exc, "reason", None)
                        if isinstance(blocked, NetworkBlockedError):
                            raise ObservationScopeError(
                                "network guard blocked observation destination: "
                                f"{blocked.reason}") from exc
                        if attempt < max_retries and (deadline - time.monotonic()) > 0.1:
                            retries_used += 1
                            delay = _retry_delay(
                                attempt, None, deadline - time.monotonic())
                            if delay > 0:
                                time.sleep(delay)
                            continue
                        raise ObservationError(
                            f"observation request failed: "
                            f"{type(exc).__name__}: {exc}") from exc
                finally:
                    _close_opener(opener)

            if status in RETRYABLE_STATUSES and attempt < max_retries:
                rem = deadline - time.monotonic()
                if rem > 0.1:
                    retry_after = next(
                        (v for k, v in response_headers.items()
                         if k.lower() == "retry-after"), None)
                    delay, jitter_s = _retry_delay_with_jitter(
                        attempt, retry_after, rem,
                        request_jitter_ms=request_jitter_ms)
                    retry_jitter_s += jitter_s
                    if delay > 0:
                        time.sleep(delay)
                    retries_used += 1
                    continue
            break

        location = next(
            (value for name, value in response_headers.items()
             if name.lower() == "location"), None)
        if follow_redirects and status in (301, 302, 303, 307, 308) \
                and location:
            if hop >= MAX_REDIRECTS:
                raise ObservationError("observation redirect limit exceeded")
            next_url = urllib.parse.urljoin(current_url, location)
            try:
                next_parsed = parse_strict_url(next_url)
            except AmbiguousURLError as exc:
                raise ObservationScopeError(
                    f"redirect URL is invalid: {exc}") from exc
            next_port = next_parsed.port or (
                443 if next_parsed.scheme == "https" else 80)
            port_changed = next_port != port
            downgraded = parsed.scheme == "https" \
                and next_parsed.scheme == "http"
            if port_changed or downgraded \
                    or not url_within_scope(next_parsed, run_scope,
                                            parse_scope_entry,
                                            normalize_scope_path,
                                            allow_unusual_paths=allow_unusual_paths) \
                    or not url_within_scope(next_parsed, intent_scope,
                                            parse_scope_entry,
                                            normalize_scope_path,
                                            allow_unusual_paths=allow_unusual_paths):
                raise ObservationScopeError(
                    "redirect leaves frozen run/intent scope: "
                    + _redact_url(next_url))
            redirect_chain.append({
                "status": status,
                "from_url": _redact_url(current_url),
                "to_url": _redact_url(next_url),
            })
            if status in (301, 302, 303) and current_method not in ("GET", "HEAD"):
                current_method = "GET"
                current_payload = None
                current_headers = {
                    k: v for k, v in current_headers.items()
                    if k.lower() != "content-type"}
            if next_parsed.host != parsed.host:
                current_headers = {
                    name: value for name, value in current_headers.items()
                    if not _is_sensitive_header(name)}
            current_url = next_url
            continue

        truncated = len(raw) > max_bytes
        raw = raw[:max_bytes]
        content_type = next(
            (value for name, value in response_headers.items()
             if name.lower() == "content-type"),
            "application/octet-stream")
        try:
            body_text: str | None = raw.decode("utf-8")
            body_base64_out = None
        except UnicodeDecodeError:
            body_text = None
            body_base64_out = base64.b64encode(raw).decode()
        cookie_names = sorted({c.name for c in cookie_jar}) \
            if cookie_jar is not None else []
        result: dict[str, Any] = {
            "method": method,
            "final_method": current_method,
            "request_url": _redact_url(url),
            "final_url": _redact_url(current_url),
            "request_headers": redact_headers(send_headers),
            "status": status,
            "response_headers": redact_headers(response_headers),
            "content_type": content_type,
            "body": body_text,
            "body_base64": body_base64_out,
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "body_byte_length": len(raw),
            "truncated": truncated,
            "redirect_chain": redirect_chain,
            "retries_used": retries_used,
            "proxy_used": bool(resolved_proxy),
            "auth_fingerprints": auth_fps,
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }
        if configured_max_ms > 0:
            runtime_ms = (time.monotonic() - started) * 1000
            result["elapsed_ms"] = max(
                0, round(runtime_ms - (initial_jitter_s + retry_jitter_s) * 1000))
            result["pacing_ms"] = round(
                (initial_jitter_s + retry_jitter_s) * 1000, 3)
            result["total_elapsed_ms"] = round(runtime_ms, 3)
            result["request_jitter_ms"] = configured_max_ms
        if body_meta is not None:
            result["request_body"] = body_meta
        if session_id:
            result["session_id"] = str(session_id)
            result["session_cookie_names"] = cookie_names
        if identity_label:
            result["identity_label"] = str(identity_label)
        if chunked_body and tls_profile:
            result["chunked_body"] = True
        if tls_profile:
            result["tls_impersonate"] = tls_profile
            # Flag UA<->TLS family mismatches in the effective request:
            # a Chrome UA over firefox/python TLS (or vice versa) is a
            # self-inflicted fingerprint contradiction that WAFs score.
            _ua_family = None
            try:
                from .tls_fingerprint import impersonate_for_user_agent
                _eff_ua = next(
                    (v for k, v in send_headers.items()
                     if str(k).lower() == "user-agent"), "")
                _ua_family = impersonate_for_user_agent(_eff_ua)
            except Exception:
                _ua_family = None
            if _ua_family is not None and _ua_family != tls_profile:
                result["transport_mismatch_warning"] = (
                    f"User-Agent family '{_ua_family}' does not match "
                    f"tls_impersonate '{tls_profile}'; keep UA, TLS "
                    "impersonation, proxy and browser engine consistent "
                    "within one session")
        elif tls_fallback:
            result["tls_impersonate_fallback"] = tls_fallback
        waf_diag = _detect_waf_block(status, response_headers, body_text)
        if waf_diag is not None:
            result.update(waf_diag)
            if not _waf_diagnostic:
                # Split fingerprint blocks from payload-pattern blocks with
                # one diagnostic retry under a neutral client profile
                # (chrome TLS impersonation, no LASR identification
                # headers). Only idempotent methods are replayed, using an
                # isolated cookie jar clone and bounded by the remaining
                # request deadline so mutating endpoints are never silently
                # executed twice and caller session cookies stay untouched.
                remaining_diag = deadline - time.monotonic()
                if method not in IDEMPOTENT_METHODS:
                    result["waf_trigger"] = "unknown"
                    result["waf_diagnostic"] = {
                        "attempted": False,
                        "reason": "non-idempotent-method",
                    }
                elif tls_impersonate == "chrome" and not include_lasr_headers:
                    result["waf_trigger"] = "payload_or_ip"
                    result["waf_diagnostic"] = {
                        "attempted": False,
                        "reason": "already-neutral-profile",
                    }
                elif remaining_diag < 0.25:
                    result["waf_trigger"] = "unknown"
                    result["waf_diagnostic"] = {
                        "attempted": False,
                        "reason": "deadline-exhausted",
                    }
                else:
                    diag: dict[str, Any] = {
                        "attempted": True, "tls_impersonate": "chrome",
                        "status": None, "blocked": None,
                    }
                    trigger = "unknown"
                    diag_jar: http.cookiejar.CookieJar | None = None
                    if cookie_jar is not None:
                        diag_jar = http.cookiejar.CookieJar()
                        for cookie in list(cookie_jar):
                            diag_jar.set_cookie(cookie)
                    try:
                        retry = perform_observation(
                            method=method, url=url, headers=headers,
                            timeout=max(0.25, min(timeout, remaining_diag)),
                            max_bytes=max_bytes,
                            run_scope=run_scope, intent_scope=intent_scope,
                            parse_scope_entry=parse_scope_entry,
                            normalize_scope_path=normalize_scope_path,
                            network_guard=network_guard, body=body,
                            json_body=json_body, body_base64=body_base64,
                            multipart=multipart, cookie_jar=diag_jar,
                            session_id=session_id,
                            identity_label=identity_label,
                            follow_redirects=follow_redirects,
                            include_lasr_headers=False, retries=0,
                            proxy_url=proxy_url,
                            tls_impersonate="chrome",
                            fingerprint_salt=fingerprint_salt,
                            _waf_diagnostic=True,
                        )
                        diag["status"] = retry.get("status")
                        diag["blocked"] = bool(retry.get("waf_blocked"))
                        trigger = ("payload_or_ip" if diag["blocked"]
                                   else "fingerprint")
                    except Exception:
                        diag["blocked"] = None
                    result["waf_trigger"] = trigger
                    result["waf_diagnostic"] = diag
        return result
    raise ObservationError("observation redirect limit exceeded")
