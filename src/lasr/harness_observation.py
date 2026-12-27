"""LASR-performed HTTP observation for the external-agent harness.

The worker asks LASR to observe a URL; LASR itself performs the bounded
GET/HEAD request after checking the frozen run scope, the narrower intent
scope, and the network guard. Worker-uploaded bytes never gain this
provenance. Sensitive request/response header values and sensitive query
values are not stored in evidence or events.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .network_guard import GuardedHTTPHandler, GuardedHTTPSHandler, \
    NetworkBlockedError, NetworkGuard
from .roe import _host_matches
from .url_policy import AmbiguousURLError, StrictURL, parse_strict_url

OBSERVATION_TOOL = "harness_http_observation"
IDENTIFICATION_HEADERS = {
    "User-Agent": "LASR-harness/0.1 (authorized security research)",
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
MAX_TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 1_048_576
MAX_REDIRECTS = 5


class ObservationError(ValueError):
    """Validation/transport error for an observation request."""


class ObservationScopeError(ObservationError):
    """URL or redirect is outside frozen run/intent scope."""


def _host_port(entry_host: str) -> tuple[str, int | None]:
    host = entry_host.strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        name, _, tail = host[1:].partition("]")
        if tail.startswith(":") and tail[1:].isdigit():
            return name, int(tail[1:])
        return name, None
    if host.count(":") == 1:
        name, _, tail = host.rpartition(":")
        if tail.isdigit():
            return name, int(tail)
    return host, None


def _path_within(path: str, prefix: str) -> bool:
    base = prefix.rstrip("/") or "/"
    return base == "/" or path == base or path.startswith(base + "/")


def url_within_scope(parsed: StrictURL, scope: list[str],
                     parse_scope_entry: Any,
                     normalize_scope_path: Any) -> bool:
    """Check scheme/host/port/path against scope entries.

    A scope entry without a port authorizes that host on any port (the
    existing harness scope semantics). An entry with a port pins it. A
    scheme-pinned entry only authorizes that scheme.
    """
    effective_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        normalized_paths = {
            normalize_scope_path(path) for path in parsed.normalized_paths}
    except Exception:
        return False
    for raw in scope:
        entry = parse_scope_entry(raw)
        if entry["kind"] != "host":
            continue
        if entry["scheme"] and entry["scheme"] != parsed.scheme:
            continue
        scope_host, scope_port = _host_port(entry["host"])
        if scope_port is not None and scope_port != effective_port:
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

    def allows(self, host: str | None) -> bool:
        return str(host or "").strip().lower().rstrip(".") in self.hosts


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
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query = urllib.parse.urlencode([
        (key, "[REDACTED]" if _is_sensitive_query_key(key) else value)
        for key, value in pairs])
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, query, ""))


def _is_sensitive_header(name: str) -> bool:
    lowered = str(name or "").lower()
    return lowered in SENSITIVE_HEADERS or any(
        marker in lowered for marker in _SENSITIVE_HEADER_MARKERS)


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: ("[REDACTED]" if _is_sensitive_header(name) else value)
        for name, value in sorted(headers.items())
    }


def validate_headers(headers: dict[str, Any] | None) -> dict[str, str]:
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
        if lowered in _FORBIDDEN_REQUEST_HEADERS:
            raise ObservationError(f"header is not allowed: {raw_name}")
        if lowered in {name.lower() for name in IDENTIFICATION_HEADERS}:
            continue  # identification headers are forced by LASR below
        if not isinstance(raw_value, str) or len(raw_value) > 8192 \
                or any(ord(c) < 32 or ord(c) == 127 for c in raw_value):
            raise ObservationError(f"invalid header value for {raw_name}")
        result[raw_name] = raw_value
    return result


def request_fingerprint(*, method: str, url: str, kind: str,
                        headers: dict[str, str], timeout: float,
                        max_bytes: int, claim_token: str) -> str:
    """HMAC identity so sensitive header values are never stored raw."""
    identity = {
        "method": method, "url": url, "kind": kind, "headers": headers,
        "timeout": timeout, "max_bytes": max_bytes,
    }
    canonical = json.dumps(identity, sort_keys=True,
                           separators=(",", ":")).encode()
    return hmac.new(claim_token.encode(), canonical,
                    hashlib.sha256).hexdigest()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: ANN001
        return None


def perform_observation(*, method: str, url: str,
                        headers: dict[str, str], timeout: float,
                        max_bytes: int, run_scope: list[str],
                        intent_scope: list[str], parse_scope_entry: Any,
                        normalize_scope_path: Any,
                        network_guard: NetworkGuard | None = None
                        ) -> dict[str, Any]:
    """Perform one bounded observation, validating every redirect hop."""
    if method not in ("GET", "HEAD"):
        raise ObservationError("observe_http method must be GET or HEAD")
    if not (0 < timeout <= MAX_TIMEOUT_SECONDS):
        raise ObservationError(
            f"timeout must be > 0 and <= {MAX_TIMEOUT_SECONDS:g} seconds")
    if not (1 <= max_bytes <= MAX_RESPONSE_BYTES):
        raise ObservationError(
            f"max_bytes must be between 1 and {MAX_RESPONSE_BYTES}")
    explicit_hosts = explicit_scope_hosts(run_scope, parse_scope_entry) \
        & explicit_scope_hosts(intent_scope, parse_scope_entry)
    guard_scope = _ExplicitScope(explicit_hosts)
    guard = network_guard or NetworkGuard()
    current_url = url
    current_headers = dict(headers)
    redirect_chain: list[dict[str, Any]] = []
    started = time.monotonic()
    deadline = started + timeout
    for hop in range(MAX_REDIRECTS + 1):
        try:
            parsed = parse_strict_url(current_url)
        except AmbiguousURLError as exc:
            raise ObservationScopeError(f"invalid observation URL: {exc}") \
                from exc
        if not url_within_scope(parsed, run_scope, parse_scope_entry,
                                normalize_scope_path):
            raise ObservationScopeError(
                "observation URL is outside frozen run scope: "
                + _redact_url(current_url))
        if not url_within_scope(parsed, intent_scope, parse_scope_entry,
                                normalize_scope_path):
            raise ObservationScopeError(
                "observation URL is outside intent scope: "
                + _redact_url(current_url))
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        allowed, reason = guard.check(parsed.host, port, scope=guard_scope)
        if not allowed:
            raise ObservationScopeError(
                f"network guard blocked observation destination: {reason}")
        send_headers = {**current_headers, **IDENTIFICATION_HEADERS}
        request = urllib.request.Request(
            current_url, headers=send_headers, method=method)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            GuardedHTTPHandler(guard, guard_scope),
            GuardedHTTPSHandler(guard, guard_scope),
            _NoRedirect())
        remaining = timeout - (time.monotonic() - started)
        if remaining <= 0:
            raise ObservationError("observation timed out")
        try:
            with opener.open(request, timeout=remaining) as response:
                status = int(response.status)
                response_headers = dict(response.headers.items())
                raw, truncated = _read_bounded(
                    response, max_bytes, deadline)
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            response_headers = dict(exc.headers.items()) if exc.headers else {}
            if exc.fp is not None:
                raw, truncated = _read_bounded(exc.fp, max_bytes, deadline)
            else:
                raw, truncated = b"", False
        except (urllib.error.URLError, TimeoutError, OSError,
                http.client.HTTPException, ssl.SSLError) as exc:
            blocked = getattr(exc, "reason", None)
            if isinstance(blocked, NetworkBlockedError):
                raise ObservationScopeError(
                    "network guard blocked observation destination: "
                    f"{blocked.reason}") from exc
            raise ObservationError(
                f"observation request failed: {type(exc).__name__}: {exc}") \
                from exc
        location = next(
            (value for name, value in response_headers.items()
             if name.lower() == "location"), None)
        if status in (301, 302, 303, 307, 308) and location:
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
            # A scope entry without a port must not let a redirect hop to
            # another service on the same host, and https must not
            # downgrade to http mid-chain.
            port_changed = next_port != port
            downgraded = parsed.scheme == "https" \
                and next_parsed.scheme == "http"
            if port_changed or downgraded \
                    or not url_within_scope(next_parsed, run_scope,
                                            parse_scope_entry,
                                            normalize_scope_path) \
                    or not url_within_scope(next_parsed, intent_scope,
                                            parse_scope_entry,
                                            normalize_scope_path):
                raise ObservationScopeError(
                    "redirect leaves frozen run/intent scope: "
                    + _redact_url(next_url))
            redirect_chain.append({
                "status": status,
                "from_url": _redact_url(current_url),
                "to_url": _redact_url(next_url),
            })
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
            body_base64 = None
        except UnicodeDecodeError:
            body_text = None
            body_base64 = base64.b64encode(raw).decode()
        return {
            "method": method,
            "request_url": _redact_url(url),
            "final_url": _redact_url(current_url),
            "request_headers": redact_headers(send_headers),
            "status": status,
            "response_headers": redact_headers(response_headers),
            "content_type": content_type,
            "body": body_text,
            "body_base64": body_base64,
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "body_byte_length": len(raw),
            "truncated": truncated,
            "redirect_chain": redirect_chain,
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }
    raise ObservationError("observation redirect limit exceeded")
