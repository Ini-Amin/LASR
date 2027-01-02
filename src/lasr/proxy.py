"""Loopback traffic-recording HTTP proxy pipeline.

The proxy records proxied HTTP request and response bodies as hash-bound
evidence and redacted metadata events. HTTPS CONNECT tunnels are relayed
without TLS interception and recorded as metadata (host, port, byte counts)
only, unless MITM recording is explicitly enabled (``mitm=True`` or
``LASR_PROXY_MITM=1``): then the proxy terminates TLS with a per-host leaf
certificate signed by a local LASR CA (``~/.local/share/lasr/mitm-ca`` by
default; clients must trust that CA), relays the plaintext, and records
complete HTTP exchanges through the same evidence pipeline. MITM never
changes which hosts are allowed: the scope allowlist, DNS pinning and
never-list checks run before CONNECT is accepted either way. It binds
loopback only and is a recording aid, not a sandbox.
"""
from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.request
import uuid
from collections import OrderedDict
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlsplit

from .runtime_security import NeverList
from .secret_hygiene import redact_secrets
from .network_guard import (NetworkGuard, connect_pinned_addresses,
                            pinned_connection_class)
from .url_policy import strict_url_allowed

SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "x-auth-token", "x-access-token",
})
HOP_BY_HOP = frozenset({
    "connection", "proxy-connection", "keep-alive", "transfer-encoding",
    "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate",
})

def redact_headers(headers: Mapping[str, Any] | list[tuple[str, Any]]) -> dict[str, str]:
    """Redact credential-bearing header values and operator secret values."""
    items = headers.items() if isinstance(headers, Mapping) else headers
    cleaned: dict[str, str] = {}
    for key, value in items:
        name = str(key)
        if name.lower() in SENSITIVE_HEADERS:
            cleaned[name] = "[REDACTED]"
        else:
            cleaned[name] = redact_secrets(str(value))
    return cleaned

def _headers_dict(headers: Mapping[str, Any] | list[tuple[str, Any]]) -> dict[str, str]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    return {str(key): str(value) for key, value in items}


def _strip_csp_header_list(
    headers: Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Drop Content-Security-Policy headers (order preserved)."""
    return [
        (str(k), str(v)) for k, v in headers
        if str(k).lower() not in {
            "content-security-policy", "content-security-policy-report-only"}
    ]

def _parse_http_stream(data: bytes) -> list[dict[str, Any]]:
    """Parse complete HTTP/1.x messages from a tapped byte stream.

    Handles Content-Length and chunked bodies; incomplete trailing
    messages are dropped. Used only for MITM exchange recording — the
    forwarded bytes are never altered by parsing.
    """
    messages: list[dict[str, Any]] = []
    pos = 0
    total = len(data)
    while pos < total:
        hdr_end = data.find(b"\r\n\r\n", pos)
        sep = 4
        if hdr_end < 0:
            hdr_end = data.find(b"\n\n", pos)
            sep = 2
        if hdr_end < 0:
            break
        head = data[pos:hdr_end].decode("latin-1", errors="replace")
        lines = head.splitlines()
        if not lines:
            break
        headers: list[tuple[str, str]] = []
        content_length: int | None = None
        chunked = False
        for line in lines[1:]:
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            headers.append((key, value))
            lk = key.lower()
            if lk == "content-length":
                try:
                    content_length = max(0, int(value))
                except ValueError:
                    content_length = None
            elif lk == "transfer-encoding" and "chunked" in value.lower():
                chunked = True
        body_start = hdr_end + sep
        body = b""
        end = body_start
        if chunked:
            cursor = body_start
            chunks: list[bytes] = []
            complete = False
            while cursor < total:
                line_end = data.find(b"\n", cursor)
                if line_end < 0:
                    break
                size_text = data[cursor:line_end].strip().split(b";", 1)[0]
                try:
                    size = int(size_text or b"0", 16)
                except ValueError:
                    break
                cursor = line_end + 1
                if size == 0:
                    # Optional trailers end at an empty line.
                    if data[cursor:cursor + 2] == b"\r\n":
                        cursor += 2
                    elif data[cursor:cursor + 1] == b"\n":
                        cursor += 1
                    else:
                        trailer_end = data.find(b"\r\n\r\n", cursor)
                        if trailer_end >= 0:
                            cursor = trailer_end + 4
                    complete = True
                    break
                if cursor + size > total:
                    break
                chunks.append(data[cursor:cursor + size])
                cursor += size
                if data[cursor:cursor + 2] == b"\r\n":
                    cursor += 2
                elif data[cursor:cursor + 1] == b"\n":
                    cursor += 1
            if not complete:
                break
            body = b"".join(chunks)
            end = cursor
        elif content_length is not None:
            if body_start + content_length > total:
                break
            body = data[body_start:body_start + content_length]
            end = body_start + content_length
        else:
            body = b""
            end = body_start
        if end <= pos:
            break
        messages.append({"start_line": lines[0], "headers": headers,
                         "body": body})
        pos = end
    return messages


class TrafficRecorder:
    """Pipeline: redact headers, store bodies as evidence, append proxy events."""

    def __init__(self, store: Any, run_id: str, *, max_body_bytes: int = 1_000_000):
        self.store = store
        self.run_id = run_id
        self.max_body_bytes = int(max_body_bytes)
        self._lock = threading.Lock()
        self._stats = {"requests": 0, "responses": 0, "denied": 0,
                       "tunnels": 0, "errors": 0}

    def _bump(self, key: str) -> None:
        with self._lock:
            self._stats[key] += 1

    def stats(self) -> dict[str, int]:
        with self._lock:
            return dict(self._stats)

    def record_exchange(self, *, request_id: str, method: str, url: str,
                        request_headers: Mapping[str, Any] | list[tuple[str, Any]],
                        request_body: bytes, status: int,
                        response_headers: Mapping[str, Any] | list[tuple[str, Any]],
                        response_body: bytes, truncated: bool,
                        duration_ms: float) -> dict[str, Any]:
        request_digest = (self.store.put_evidence(
            request_body, "application/octet-stream", run_id=self.run_id,
            tool="proxy_request", tool_call_id=request_id)
            if request_body else "")
        response_dict = _headers_dict(response_headers)
        content_type = next((value for key, value in response_dict.items()
                             if key.lower() == "content-type"), "")
        response_digest = self.store.put_evidence(
            response_body, content_type or "application/octet-stream",
            run_id=self.run_id, tool="proxy", tool_call_id=request_id)
        request_payload = {
            "run_id": self.run_id, "request_id": request_id,
            "method": method, "url": url,
            "headers": redact_headers(request_headers),
            "body_sha256": request_digest, "body_bytes": len(request_body),
        }
        response_payload = {
            "run_id": self.run_id, "request_id": request_id,
            "method": method, "url": url, "status": status,
            "headers": redact_headers(response_dict),
            "body_sha256": response_digest, "body_bytes": len(response_body),
            "truncated": bool(truncated),
            "duration_ms": round(float(duration_ms), 3),
        }
        self.store.append("proxy.request", request_payload)
        self.store.append("proxy.response", response_payload)
        self._bump("requests")
        self._bump("responses")
        return {"request_id": request_id, "request_body_sha256": request_digest,
                "response_body_sha256": response_digest,
                "response_body_bytes": len(response_body),
                "truncated": bool(truncated)}

    def record_denied(self, *, request_id: str, method: str, url: str,
                      host: str, reason: str, error: str) -> None:
        self.store.append("proxy.denied", {
            "run_id": self.run_id, "request_id": request_id,
            "method": method, "url": url, "host": host,
            "reason": reason, "error": error})
        self._bump("denied")

    def record_tunnel_started(self, *, request_id: str, host: str, port: int) -> None:
        self.store.append("proxy.tunnel_started", {
            "run_id": self.run_id, "request_id": request_id,
            "method": "CONNECT", "host": host, "port": port})
        self._bump("tunnels")

    def record_tunnel_closed(self, *, request_id: str, host: str, port: int,
                             bytes_client_to_upstream: int,
                             bytes_upstream_to_client: int,
                             duration_ms: float, truncated: bool) -> None:
        self.store.append("proxy.tunnel_closed", {
            "run_id": self.run_id, "request_id": request_id,
            "host": host, "port": port,
            "bytes_client_to_upstream": bytes_client_to_upstream,
            "bytes_upstream_to_client": bytes_upstream_to_client,
            "duration_ms": round(float(duration_ms), 3),
            "truncated": bool(truncated)})

    def record_error(self, *, request_id: str, url: str,
                     error_type: str, message: str) -> None:
        self.store.append("proxy.error", {
            "run_id": self.run_id, "request_id": request_id, "url": url,
            "error_type": error_type, "message": message[:500]})
        self._bump("errors")

class _ProxyError(Exception):
    def __init__(self, status: int, error: str, message: str):
        super().__init__(message)
        self.status = status
        self.error = error
        self.message = message

class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:
        pass

    @property
    def proxy(self) -> "RecordingProxy":
        return self.server.proxy  # type: ignore[attr-defined]

    def do_GET(self) -> None:  # noqa: N802
        self.proxy._handle_http(self)

    do_HEAD = do_GET
    do_POST = do_GET
    do_PUT = do_GET
    do_PATCH = do_GET
    do_DELETE = do_GET
    do_OPTIONS = do_GET

    def do_CONNECT(self) -> None:  # noqa: N802
        self.proxy._handle_connect(self)

class RecordingProxy:
    """Loopback forward proxy that records traffic into the event store."""

    def __init__(self, *, store: Any, run_id: str, scope: Any,
                 identify: tuple[str, str], host_registry: Any = None,
                 never_list: NeverList | None = None,
                 extra_headers: Mapping[str, str] | None = None,
                 host: str = "127.0.0.1", port: int = 0,
                 max_body_bytes: int = 1_000_000, timeout: float = 30.0,
                 max_tunnel_bytes: int = 10_000_000,
                 network_guard: Any = None,
                 mitm: bool | None = None,
                 mitm_ca_dir: str | Path | None = None,
                 mitm_verify_upstream: bool | None = None,
                 mitm_upstream_ca_file: str | Path | None = None,
                 relax_csp: bool = False):
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("recording proxy binds loopback only (127.0.0.1, localhost, or ::1)")
        if int(port) < 0 or int(port) > 65535:
            raise ValueError("proxy port must be between 0 and 65535")
        if max_body_bytes < 1 or timeout <= 0 or max_tunnel_bytes < 1:
            raise ValueError("proxy limits must be positive")
        self.host = "127.0.0.1" if host == "localhost" else host
        self.port = int(port)
        self.store = store
        self.run_id = run_id
        self.scope = scope
        self.identify = identify
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        self.host_registry = host_registry
        self.never_list = never_list
        self.max_body_bytes = int(max_body_bytes)
        self.timeout = float(timeout)
        self.max_tunnel_bytes = int(max_tunnel_bytes)
        if network_guard is None:
            allow_private = os.environ.get(
                "LASR_ALLOW_PRIVATE_NETWORKS", "").strip().lower() in {
                    "1", "true", "yes", "on"}
            network_guard = NetworkGuard(allow_private=allow_private)
        self.network_guard = network_guard
        self.recorder = TrafficRecorder(store, run_id, max_body_bytes=self.max_body_bytes)
        if mitm is None:
            mitm = os.environ.get("LASR_PROXY_MITM", "").strip().lower() in {
                "1", "true", "yes", "on"}
        self.mitm = bool(mitm)
        if mitm_verify_upstream is None:
            verify_env = os.environ.get(
                "LASR_PROXY_MITM_VERIFY_UPSTREAM", "").strip().lower()
            if not verify_env:
                mitm_verify_upstream = True
            elif verify_env in {"0", "false", "no", "off"}:
                mitm_verify_upstream = False
            elif verify_env in {"1", "true", "yes", "on"}:
                mitm_verify_upstream = True
            else:
                raise ValueError("LASR_PROXY_MITM_VERIFY_UPSTREAM must be a boolean")
        self.mitm_verify_upstream = bool(mitm_verify_upstream)
        ca_file = (mitm_upstream_ca_file or
                   os.environ.get("LASR_PROXY_MITM_UPSTREAM_CA_FILE"))
        self.mitm_upstream_ca_file = Path(ca_file).expanduser() if ca_file else None
        self.mitm_ca_dir = Path(
            mitm_ca_dir
            or os.environ.get("LASR_PROXY_MITM_CA_DIR")
            or (Path.home() / ".local" / "share" / "lasr" / "mitm-ca"))
        self._mitm_leaves: OrderedDict[str, ssl.SSLContext] = OrderedDict()
        self._mitm_max_leaves = 256
        self._mitm_lock = threading.RLock()
        # When True, CSP response headers are stripped before relaying
        # (recovery path for Self-Complete Captcha minting only; the
        # recorded exchange reflects exactly what was sent downstream).
        self.relax_csp = bool(relax_csp)
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def start(self) -> "RecordingProxy":
        from .kill_switch import assert_not_killed
        assert_not_killed("proxy.start")
        with self._lock:
            if self._server is not None:
                return self
            server = ThreadingHTTPServer((self.host, self.port), _ProxyHandler)
            server.daemon_threads = True
            server.proxy = self  # type: ignore[attr-defined]
            self._server = server
            self.port = int(server.server_address[1])
            self._thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.05},
                daemon=True, name="lasr-recording-proxy")
            self._thread.start()
        return self

    def close(self) -> None:
        with self._lock:
            server, thread = self._server, self._thread
            self._server = None
            self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=2.0)

    def stats(self) -> dict[str, int]:
        return self.recorder.stats()

    def __enter__(self) -> "RecordingProxy":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- request handling -------------------------------------------------
    def _resolve_guard(self, host: str, port: int | None) -> tuple[str, list[str]]:
        guard = self.network_guard
        if guard is None:
            return "", []
        allowed, reason, addresses = guard.resolve_checked(
            host, port, scope=self.scope)
        return ("" if allowed else reason), (addresses if allowed else [])

    def _is_self_target(self, host: str, port: Any) -> bool:
        """True when a request targets this proxy's own listening socket."""
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            return False
        if port_int != int(self.port):
            return False
        normalized = str(host or "").strip().lower().strip("[]")
        if normalized in {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"}:
            return True
        return normalized == str(self.host).strip("[]").lower()

    def _allowed(self, url: str) -> tuple[bool, str, Any]:
        ok, reason, parsed = strict_url_allowed(self.scope, url)
        if not ok and parsed is not None and self.host_registry is not None \
                and self.host_registry.is_approved(parsed.host):
            ok, reason = True, ""
        return ok, reason, parsed

    def _send_json(self, handler: BaseHTTPRequestHandler, status: int,
                   payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        handler.send_response_only(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        if handler.command != "HEAD":
            try:
                handler.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
        handler.close_connection = True

    def _read_chunked(self, handler: BaseHTTPRequestHandler) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = handler.rfile.readline(1024)
            if not line:
                raise _ProxyError(400, "bad_chunked_body", "truncated chunked body")
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError as exc:
                raise _ProxyError(400, "bad_chunked_body", "invalid chunk size") from exc
            if size == 0:
                while True:
                    trailer = handler.rfile.readline(1024)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            if size < 0:
                raise _ProxyError(400, "bad_chunked_body", "negative chunk size")
            if size > self.max_body_bytes - total:
                raise _ProxyError(413, "request_too_large",
                                  f"request body exceeds {self.max_body_bytes} bytes")
            total += size
            if total > self.max_body_bytes:
                raise _ProxyError(413, "request_too_large",
                                  f"request body exceeds {self.max_body_bytes} bytes")
            data = handler.rfile.read(size)
            if len(data) != size:
                raise _ProxyError(400, "bad_chunked_body", "truncated chunk")
            chunks.append(data)
            handler.rfile.read(2)  # trailing CRLF
        return b"".join(chunks)

    def _read_request_body(self, handler: BaseHTTPRequestHandler) -> bytes:
        transfer = (handler.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer:
            return self._read_chunked(handler)
        raw_length = handler.headers.get("Content-Length")
        if raw_length is None:
            return b""
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise _ProxyError(400, "bad_content_length", "invalid Content-Length") from exc
        if length < 0:
            raise _ProxyError(400, "bad_content_length", "negative Content-Length")
        if length > self.max_body_bytes:
            raise _ProxyError(413, "request_too_large",
                              f"request body exceeds {self.max_body_bytes} bytes")
        body = handler.rfile.read(length)
        if len(body) != length:
            raise _ProxyError(400, "truncated_body", "request body shorter than Content-Length")
        return body

    def _handle_http(self, handler: BaseHTTPRequestHandler) -> None:
        from .kill_switch import assert_not_killed
        assert_not_killed("proxy.http")
        request_id = uuid.uuid4().hex[:12]
        started = time.monotonic()
        raw_url = handler.path
        if not raw_url.startswith(("http://", "https://")):
            host_header = handler.headers.get("Host") or ""
            if not host_header:
                self._send_json(handler, 400, {
                    "error": "missing_host", "message": "absolute URL or Host header required"})
                return
            raw_url = f"http://{host_header}{raw_url if raw_url.startswith('/') else '/' + raw_url}"
        ok, reason, parsed = self._allowed(raw_url)
        if not ok:
            error = "ambiguous_url" if reason.startswith("ambiguous_url") else "out_of_scope"
            host = parsed.host if parsed is not None else ""
            self.recorder.record_denied(
                request_id=request_id, method=handler.command, url=raw_url,
                host=host, reason=reason, error=error)
            self._send_json(handler, 400 if error == "ambiguous_url" else 403,
                            {"error": error, "reason": reason, "url": raw_url})
            return
        assert parsed is not None
        try:
            guard_port = parsed.port or (
                443 if parsed.scheme == "https" else 80)
        except ValueError:
            guard_port = None
        if self._is_self_target(parsed.host, guard_port):
            self.recorder.record_denied(
                request_id=request_id, method=handler.command, url=raw_url,
                host=parsed.host, reason="proxy_loop", error="proxy_loop")
            self._send_json(handler, 403, {
                "error": "proxy_loop", "reason": "proxy_loop",
                "url": raw_url})
            return
        blocked_reason, pinned_addresses = self._resolve_guard(
            parsed.host, guard_port)
        if blocked_reason:
            self.recorder.record_denied(
                request_id=request_id, method=handler.command, url=raw_url,
                host=parsed.host, reason=blocked_reason,
                error=blocked_reason)
            self._send_json(handler, 403, {
                "error": blocked_reason, "reason": blocked_reason,
                "url": raw_url})
            return
        if self.never_list is not None:
            violation = self.never_list.check_host(parsed.host)
            if violation is not None:
                self.recorder.record_denied(
                    request_id=request_id, method=handler.command, url=raw_url,
                    host=parsed.host, reason=violation.message,
                    error="never_list_violation")
                self._send_json(handler, 403, {
                    "error": "never_list_violation", "reason": violation.message,
                    "url": raw_url})
                return
        try:
            body = self._read_request_body(handler)
        except _ProxyError as exc:
            self.recorder.record_denied(
                request_id=request_id, method=handler.command, url=raw_url,
                host=parsed.host, reason=exc.message, error=exc.error)
            self._send_json(handler, exc.status, {"error": exc.error,
                                                  "message": exc.message})
            return
        protected_headers = {**self.extra_headers, self.identify[0]: self.identify[1]}
        protected_lower = {k.lower() for k in protected_headers}
        headers: dict[str, str] = {}
        for key, value in handler.headers.items():
            lowered = key.lower()
            if lowered in HOP_BY_HOP or lowered in protected_lower:
                continue
            headers[key] = value
        for key, value in protected_headers.items():
            headers[key] = value
        headers["Host"] = urlsplit(raw_url).netloc
        headers["Connection"] = "close"
        if "Content-Length" in handler.headers or body or handler.command in {
                "POST", "PUT", "PATCH"}:
            headers["Content-Length"] = str(len(body))
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        target = parsed.path + (("?" + parsed.query) if parsed.query else "")
        connection_cls: Any
        if parsed.scheme == "https":
            connection_cls = http.client.HTTPSConnection
            conn_kwargs: dict[str, Any] = {
                "context": ssl.create_default_context()}
        else:
            connection_cls = http.client.HTTPConnection
            conn_kwargs = {}
        if pinned_addresses:
            connection_cls = pinned_connection_class(
                connection_cls, self.network_guard or NetworkGuard(),
                self.scope, addresses=pinned_addresses)
        connection = connection_cls(
            parsed.host, port, timeout=self.timeout, **conn_kwargs)
        try:
            connection.request(handler.command, target, body=body or None,
                               headers=headers)
            response = connection.getresponse()
            raw = response.read(self.max_body_bytes + 1)
            truncated = len(raw) > self.max_body_bytes
            raw = raw[:self.max_body_bytes]
            status, reason_text = response.status, response.reason
            response_headers = list(response.getheaders())
        except (OSError, http.client.HTTPException) as exc:
            self.recorder.record_error(
                request_id=request_id, url=raw_url,
                error_type=type(exc).__name__, message=str(exc))
            self._send_json(handler, 502, {
                "error": "upstream_error", "message": f"{type(exc).__name__}: {exc}"})
            return
        finally:
            connection.close()
        if self.relax_csp:
            response_headers = _strip_csp_header_list(response_headers)
        self.recorder.record_exchange(
            request_id=request_id, method=handler.command, url=raw_url,
            request_headers=headers, request_body=body, status=status,
            response_headers=response_headers, response_body=raw,
            truncated=truncated,
            duration_ms=(time.monotonic() - started) * 1000.0)
        out_headers: list[tuple[str, str]] = []
        for key, value in response_headers:
            if key.lower() in HOP_BY_HOP or key.lower() == "content-length":
                continue
            out_headers.append((key, value))
        if handler.command == "HEAD":
            upstream_length = next((value for key, value in response_headers
                                    if key.lower() == "content-length"), None)
            out_headers.append(("Content-Length",
                                upstream_length if upstream_length is not None else str(len(raw))))
        else:
            out_headers.append(("Content-Length", str(len(raw))))
        out_headers.append(("Connection", "close"))
        handler.send_response_only(status, reason_text)
        for key, value in out_headers:
            handler.send_header(key, value)
        handler.end_headers()
        if handler.command != "HEAD":
            try:
                handler.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass
        handler.close_connection = True

    def _handle_connect(self, handler: BaseHTTPRequestHandler) -> None:
        from .kill_switch import assert_not_killed
        assert_not_killed("proxy.connect")
        request_id = uuid.uuid4().hex[:12]
        started = time.monotonic()
        authority = handler.path
        try:
            parsed = urlsplit("//" + authority)
            host = parsed.hostname or ""
            port = parsed.port or 443
        except ValueError:
            self._send_json(handler, 400, {"error": "bad_connect_target",
                                           "target": authority})
            return
        if not host:
            self._send_json(handler, 400, {"error": "bad_connect_target",
                                           "target": authority})
            return
        host_for_url = f"[{host}]" if ":" in host else host
        url = f"https://{host_for_url}:{port}/"
        if self._is_self_target(host, port):
            self.recorder.record_denied(
                request_id=request_id, method="CONNECT", url=url, host=host,
                reason="proxy_loop", error="proxy_loop")
            self._send_json(handler, 403, {
                "error": "proxy_loop", "reason": "proxy_loop", "url": url})
            return
        ok, reason, parsed_url = self._allowed(url)
        if not ok:
            error = "ambiguous_url" if reason.startswith("ambiguous_url") else "out_of_scope"
            self.recorder.record_denied(
                request_id=request_id, method="CONNECT", url=url, host=host,
                reason=reason, error=error)
            self._send_json(handler, 400 if error == "ambiguous_url" else 403,
                            {"error": error, "reason": reason, "url": url})
            return
        blocked_reason, pinned_addresses = self._resolve_guard(host, port)
        if blocked_reason:
            self.recorder.record_denied(
                request_id=request_id, method="CONNECT", url=url, host=host,
                reason=blocked_reason, error=blocked_reason)
            self._send_json(handler, 403, {
                "error": blocked_reason, "reason": blocked_reason, "url": url})
            return
        if self.never_list is not None:
            violation = self.never_list.check_host(host)
            if violation is not None:
                self.recorder.record_denied(
                    request_id=request_id, method="CONNECT", url=url, host=host,
                    reason=violation.message, error="never_list_violation")
                self._send_json(handler, 403, {
                    "error": "never_list_violation", "reason": violation.message,
                    "url": url})
                return
        try:
            if pinned_addresses:
                upstream = connect_pinned_addresses(
                    pinned_addresses, port, timeout=self.timeout)
            else:
                upstream = socket.create_connection((host, port), timeout=self.timeout)
        except OSError as exc:
            self.recorder.record_error(
                request_id=request_id, url=url,
                error_type=type(exc).__name__, message=str(exc))
            self._send_json(handler, 502, {
                "error": "upstream_error", "message": f"{type(exc).__name__}: {exc}"})
            return
        if self.mitm:
            self._handle_connect_mitm(
                handler, request_id=request_id, started=started,
                host=host, port=port, upstream=upstream)
            return
        client = handler.connection
        bytes_client_to_upstream = 0
        bytes_upstream_to_client = 0
        truncated = False
        try:
            handler.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            handler.wfile.flush()
            self.recorder.record_tunnel_started(
                request_id=request_id, host=host, port=port)
            client.settimeout(self.timeout)
            upstream.settimeout(self.timeout)
            while True:
                try:
                    readable, _, _ = select.select([client, upstream], [], [],
                                                   self.timeout)
                except (OSError, ValueError):
                    break
                if not readable:
                    break
                closed = False
                for sock in readable:
                    try:
                        data = sock.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        closed = True
                        break
                    target = upstream if sock is client else client
                    try:
                        target.sendall(data)
                    except OSError:
                        closed = True
                        break
                    if sock is client:
                        bytes_client_to_upstream += len(data)
                    else:
                        bytes_upstream_to_client += len(data)
                    if bytes_client_to_upstream + bytes_upstream_to_client > self.max_tunnel_bytes:
                        truncated = True
                        closed = True
                        break
                if closed:
                    break
        finally:
            try:
                upstream.close()
            except OSError:
                pass
            self.recorder.record_tunnel_closed(
                request_id=request_id, host=host, port=port,
                bytes_client_to_upstream=bytes_client_to_upstream,
                bytes_upstream_to_client=bytes_upstream_to_client,
                duration_ms=(time.monotonic() - started) * 1000.0,
                truncated=truncated)
            handler.close_connection = True

    # -- opt-in MITM recording (LASR_PROXY_MITM / mitm=True) ----------------

    @staticmethod
    def _prepare_private_key_file(path: Path) -> None:
        if not path.exists():
            fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)

    def _mitm_ca(self) -> tuple[Path, Path]:
        with self._mitm_lock:
            ca_dir = self.mitm_ca_dir
            ca_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            with contextlib.suppress(OSError):
                os.chmod(ca_dir, 0o700)
            crt = ca_dir / "ca.crt"
            key = ca_dir / "ca.key"
            if crt.exists() and key.exists():
                with contextlib.suppress(OSError):
                    os.chmod(key, 0o600)
                return crt, key
            openssl = shutil.which("openssl")
            if not openssl:
                raise _ProxyError(502, "mitm_unavailable",
                                  "openssl binary unavailable for MITM recording")
            self._prepare_private_key_file(key)
            subprocess.run(
                [openssl, "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", str(key), "-out", str(crt), "-days", "3650",
                 "-nodes", "-subj", "/CN=LASR MITM CA",
                 "-addext", "basicConstraints=critical,CA:TRUE",
                 "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-addext", "subjectKeyIdentifier=hash"],
                check=True, capture_output=True, timeout=60)
            with contextlib.suppress(OSError):
                os.chmod(key, 0o600)
            return crt, key

    def _upstream_tls_context(self, host: str) -> ssl.SSLContext:
        """Build a real verifying context, with an explicit loopback exception."""
        from .kill_switch import assert_not_killed
        assert_not_killed("proxy.upstream.tls")
        if self.mitm_verify_upstream:
            ca_file = (str(self.mitm_upstream_ca_file)
                       if self.mitm_upstream_ca_file is not None else None)
            try:
                return ssl.create_default_context(cafile=ca_file)
            except (OSError, ssl.SSLError) as exc:
                # Never turn a CA-loading problem into insecure fallback.
                raise ssl.SSLError("upstream CA bundle could not be loaded") from exc
        try:
            address = ipaddress.ip_address(host)
            is_loopback = address.is_loopback
        except ValueError:
            is_loopback = host.strip().casefold().rstrip(".") == "localhost"
        if not is_loopback:
            raise ssl.SSLCertVerificationError(
                "upstream TLS verification may not be disabled outside loopback")
        return ssl._create_unverified_context()

    def _mitm_leaf_context(self, host: str) -> ssl.SSLContext:
        with self._mitm_lock:
            cached = self._mitm_leaves.get(host)
            if cached is not None:
                self._mitm_leaves.move_to_end(host)
                return cached
            ca_crt, ca_key = self._mitm_ca()
            openssl = shutil.which("openssl")
            if not openssl:
                raise _ProxyError(502, "mitm_unavailable",
                                  "openssl binary unavailable for MITM recording")
            ca_dir = self.mitm_ca_dir
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", host) or "host"
            leaf_crt = ca_dir / f"{safe}.crt"
            leaf_key = ca_dir / f"{safe}.key"
            if not (leaf_crt.exists() and leaf_key.exists()):
                csr = ca_dir / f"{safe}.csr"
                ext = ca_dir / f"{safe}.ext"
                try:
                    ipaddress.ip_address(host)
                    san = f"IP:{host}"
                except ValueError:
                    san = f"DNS:{host}"
                try:
                    ext.write_text(
                        f"subjectAltName={san}\n"
                        "authorityKeyIdentifier=keyid,issuer\n"
                        "basicConstraints=CA:FALSE\n",
                        encoding="utf-8")
                    self._prepare_private_key_file(leaf_key)
                    subprocess.run(
                        [openssl, "req", "-newkey", "rsa:2048", "-nodes",
                         "-keyout", str(leaf_key), "-out", str(csr),
                         "-subj", f"/CN={host}"],
                        check=True, capture_output=True, timeout=60)
                    subprocess.run(
                        [openssl, "x509", "-req", "-in", str(csr),
                         "-CA", str(ca_crt), "-CAkey", str(ca_key),
                         "-CAcreateserial", "-out", str(leaf_crt),
                         "-days", "3650", "-extfile", str(ext)],
                        check=True, capture_output=True, timeout=60)
                    with contextlib.suppress(OSError):
                        os.chmod(leaf_key, 0o600)
                finally:
                    with contextlib.suppress(OSError):
                        csr.unlink()
                    with contextlib.suppress(OSError):
                        ext.unlink()
            else:
                with contextlib.suppress(OSError):
                    os.chmod(leaf_key, 0o600)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(leaf_crt), str(leaf_key))
            while len(self._mitm_leaves) >= self._mitm_max_leaves:
                self._mitm_leaves.popitem(last=False)
            self._mitm_leaves[host] = ctx
            return ctx

    def _record_mitm_exchanges(self, request_id: str, host: str, port: int,
                               client_bytes: bytes, upstream_bytes: bytes,
                               truncated: bool, duration_ms: float) -> None:
        requests = _parse_http_stream(client_bytes)
        responses = _parse_http_stream(upstream_bytes)
        host_for_url = f"[{host}]" if ":" in host else host
        for index, req in enumerate(requests):
            parts = str(req["start_line"]).split()
            method = parts[0] if parts else "GET"
            path = parts[1] if len(parts) > 1 else "/"
            url = path if re.match(r"^https?://", path) else \
                f"https://{host_for_url}:{port}{path}"
            resp = responses[index] if index < len(responses) else None
            status = 0
            resp_headers: list[tuple[str, str]] = []
            resp_body = b""
            if resp is not None:
                resp_parts = str(resp["start_line"]).split()
                if len(resp_parts) > 1:
                    try:
                        status = int(resp_parts[1])
                    except ValueError:
                        status = 0
                resp_headers = list(resp["headers"])
                resp_body = bytes(resp["body"])
            self.recorder.record_exchange(
                request_id=f"{request_id}:{index}", method=method, url=url,
                request_headers=list(req["headers"]),
                request_body=bytes(req["body"]), status=status,
                response_headers=resp_headers, response_body=resp_body,
                truncated=truncated, duration_ms=duration_ms)

    def _read_chunked_fp(self, fp: Any) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            line = fp.readline(1024)
            if not line:
                raise _ProxyError(400, "bad_chunked_body", "truncated chunked body")
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError as exc:
                raise _ProxyError(400, "bad_chunked_body", "invalid chunk size") from exc
            if size == 0:
                while True:
                    trailer = fp.readline(1024)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                break
            if size < 0 or total + size > self.max_body_bytes:
                raise _ProxyError(413, "request_too_large",
                                  "request body exceeds proxy limit")
            data = fp.read(size)
            if len(data) != size:
                raise _ProxyError(400, "truncated_body", "truncated chunk")
            chunks.append(data)
            total += size
            fp.read(2)  # trailing CRLF
        return b"".join(chunks)

    def _relay_mitm_relaxed_once(
        self, cl_tls: ssl.SSLSocket, up_tls: ssl.SSLSocket, *,
        host: str, port: int, request_id: str, started: float,
        client_buf: bytearray, upstream_buf: bytearray,
    ) -> bool:
        """One decrypted exchange with CSP headers stripped on the way back.

        Recovery-only path (Self-Complete Captcha): the browser gets the
        document without its Content-Security-Policy, so widget
        subresources (script/frame/connect to Google) are no longer
        blocked. The recorded exchange reflects exactly what was sent.
        Always closes after one exchange (Connection: close semantics).
        Returns the truncated flag for tunnel bookkeeping.
        """
        ex_started = time.monotonic()
        fp = cl_tls.makefile("rb")
        up_conn: http.client.HTTPConnection | None = None
        response_sent = False
        try:
            request_line = fp.readline(65536)
            if not request_line:
                return False
            client_buf.extend(request_line)
            parts = request_line.decode("latin-1").strip().split()
            if len(parts) < 2:
                return False
            method = parts[0].upper()
            target = parts[1]
            headers = http.client.parse_headers(fp)
            for key, value in headers.items():
                client_buf.extend(f"{key}: {value}\r\n".encode("latin-1", "replace"))
            transfer = (headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in transfer:
                body = self._read_chunked_fp(fp)
            else:
                raw_length = headers.get("Content-Length")
                length = int(raw_length) if raw_length else 0
                if length < 0 or length > self.max_body_bytes:
                    raise _ProxyError(413, "request_too_large",
                                      "request body exceeds proxy limit")
                body = fp.read(length) if length else b""
                if len(body) != length:
                    raise _ProxyError(400, "truncated_body",
                                      "request body shorter than Content-Length")
            client_buf.extend(body)
            if target.startswith(("http://", "https://")):
                parsed_target = urlsplit(target)
                path_only = parsed_target.path or "/"
                if parsed_target.query:
                    path_only += "?" + parsed_target.query
                url = target
            else:
                path_only = target
                host_for_url = f"[{host}]" if ":" in host else host
                url = f"https://{host_for_url}:{port}{target}"
            up_conn = http.client.HTTPConnection(
                host, port, timeout=self.timeout)
            up_conn.sock = up_tls
            fwd: dict[str, str] = {}
            for key, value in headers.items():
                lowered = str(key).lower()
                if lowered in HOP_BY_HOP or lowered in {
                        "host", "content-length", "proxy-connection"}:
                    continue
                fwd[str(key)] = str(value)
            fwd["Host"] = str(headers.get("Host") or host)
            if body or method in {"POST", "PUT", "PATCH"} \
                    or headers.get("Content-Length") is not None:
                fwd["Content-Length"] = str(len(body))
            up_conn.putrequest(method, path_only, skip_host=True,
                               skip_accept_encoding=True)
            for key, value in fwd.items():
                up_conn.putheader(key, value)
            up_conn.endheaders(body or None)
            response = up_conn.getresponse()
            raw = response.read(self.max_body_bytes + 1)
            truncated = len(raw) > self.max_body_bytes
            raw = raw[:self.max_body_bytes]
            resp_headers = _strip_csp_header_list(
                list(response.getheaders()))
            self.recorder.record_exchange(
                request_id=f"{request_id}:0", method=method, url=url,
                request_headers=list(headers.items()), request_body=body,
                status=response.status, response_headers=resp_headers,
                response_body=raw, truncated=truncated,
                duration_ms=(time.monotonic() - ex_started) * 1000.0)
            upstream_buf.extend(
                f"HTTP/1.1 {response.status} {response.reason}\r\n"
                .encode("latin-1", "replace"))
            for key, value in resp_headers:
                upstream_buf.extend(
                    f"{key}: {value}\r\n".encode("latin-1", "replace"))
            upstream_buf.extend(b"\r\n")
            upstream_buf.extend(raw)
            out_lines = [
                f"HTTP/1.1 {response.status} {response.reason}\r\n"]
            for key, value in resp_headers:
                lowered = str(key).lower()
                if lowered in HOP_BY_HOP or lowered == "content-length":
                    continue
                out_lines.append(f"{key}: {value}\r\n")
            if method == "HEAD":
                upstream_length = response.getheader("Content-Length")
                out_lines.append(
                    f"Content-Length: {upstream_length or 0}\r\n")
            else:
                out_lines.append(f"Content-Length: {len(raw)}\r\n")
            out_lines.append("Connection: close\r\n\r\n")
            cl_tls.sendall("".join(out_lines).encode("latin-1", "replace"))
            response_sent = True
            if method != "HEAD" and raw:
                cl_tls.sendall(raw)
            return truncated
        except _ProxyError as exc:
            self.recorder.record_error(
                request_id=request_id, url=f"https://{host}:{port}/",
                error_type=exc.error, message=exc.message[:500])
            if not response_sent:
                try:
                    cl_tls.sendall(
                        f"HTTP/1.1 {exc.status} Proxy Error\r\n"
                        "Content-Length: 0\r\nConnection: close\r\n\r\n"
                        .encode("latin-1"))
                except OSError:
                    pass
            return False
        except (OSError, ssl.SSLError, http.client.HTTPException,
                ValueError) as exc:
            self.recorder.record_error(
                request_id=request_id, url=f"https://{host}:{port}/",
                error_type=type(exc).__name__, message=str(exc)[:500])
            if not response_sent:
                try:
                    cl_tls.sendall(
                        b"HTTP/1.1 502 Bad Gateway\r\n"
                        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass
            return False
        finally:
            try:
                fp.close()
            except Exception:
                pass
            if up_conn is not None:
                try:
                    up_conn.close()
                except Exception:
                    pass

    def _handle_connect_mitm(self, handler: BaseHTTPRequestHandler, *,
                             request_id: str, started: float, host: str,
                             port: int, upstream: socket.socket) -> None:
        client = handler.connection
        url = f"https://{host}:{port}/"
        try:
            leaf_ctx = self._mitm_leaf_context(host)
        except Exception as exc:
            self.recorder.record_error(
                request_id=request_id, url=url,
                error_type=type(exc).__name__, message=str(exc))
            try:
                upstream.close()
            except OSError:
                pass
            self._send_json(handler, 502, {
                "error": "mitm_unavailable", "message": str(exc)[:300]})
            return
        client_buf = bytearray()
        upstream_buf = bytearray()
        truncated = False
        relaxed_done = False
        up_tls: ssl.SSLSocket | None = None
        cl_tls: ssl.SSLSocket | None = None
        try:
            # Scope, DNS pinning and never-list already ran for this CONNECT.
            # TLS validates the chain/hostname by default. Disabling that is
            # an explicit insecure choice for loopback labs, never remote hosts.
            up_ctx = self._upstream_tls_context(host)
            handler.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            handler.wfile.flush()
            up_tls = up_ctx.wrap_socket(upstream, server_hostname=host)
            cl_tls = leaf_ctx.wrap_socket(client, server_side=True)
            self.recorder.record_tunnel_started(
                request_id=request_id, host=host, port=port)
            cl_tls.settimeout(self.timeout)
            up_tls.settimeout(self.timeout)
            if self.relax_csp:
                truncated = self._relay_mitm_relaxed_once(
                    cl_tls, up_tls, host=host, port=port,
                    request_id=request_id, started=started,
                    client_buf=client_buf, upstream_buf=upstream_buf)
                relaxed_done = True
                return
            while True:
                try:
                    readable, _, _ = select.select([cl_tls, up_tls], [], [],
                                                   self.timeout)
                except (OSError, ValueError):
                    break
                if not readable:
                    break
                closed = False
                for sock in readable:
                    try:
                        data = sock.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        closed = True
                        break
                    target = up_tls if sock is cl_tls else cl_tls
                    try:
                        target.sendall(data)
                    except OSError:
                        closed = True
                        break
                    if sock is cl_tls:
                        client_buf.extend(data)
                    else:
                        upstream_buf.extend(data)
                    if (len(client_buf) + len(upstream_buf)
                            > self.max_tunnel_bytes):
                        truncated = True
                        closed = True
                        break
                if closed:
                    break
        except (OSError, ssl.SSLError) as exc:
            self.recorder.record_error(
                request_id=request_id, url=url,
                error_type=type(exc).__name__, message=str(exc))
        finally:
            for raw_sock in (cl_tls, up_tls, upstream):
                if raw_sock is not None:
                    try:
                        raw_sock.close()
                    except OSError:
                        pass
            duration_ms = (time.monotonic() - started) * 1000.0
            self.recorder.record_tunnel_closed(
                request_id=request_id, host=host, port=port,
                bytes_client_to_upstream=len(client_buf),
                bytes_upstream_to_client=len(upstream_buf),
                duration_ms=duration_ms, truncated=truncated)
            handler.close_connection = True
            if not relaxed_done:
                try:
                    self._record_mitm_exchanges(
                        request_id, host, port, bytes(client_buf),
                        bytes(upstream_buf), truncated, duration_ms)
                except Exception:
                    pass


class ForcedProxyHandler(urllib.request.ProxyHandler):
    """Route urllib requests through a proxy even when no_proxy is set."""

    def __init__(self, proxy_url: str):
        super().__init__({"http": proxy_url, "https": proxy_url})
        self.proxy_url = proxy_url

    def proxy_open(self, req: Any, proxy: str, type: str) -> Any:
        import base64
        parse_proxy = getattr(urllib.request, "_parse_proxy")
        orig_type = req.type
        proxy_type, user, password, hostport = parse_proxy(proxy)
        if proxy_type is None:
            proxy_type = orig_type
        if user and password:
            user_pass = f"{unquote(user)}:{unquote(password)}"
            creds = base64.b64encode(user_pass.encode()).decode("ascii")
            req.add_header("Proxy-authorization", "Basic " + creds)
        hostport = unquote(hostport)
        req.set_proxy(hostport, proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            # https requests tunnel through the plain http handler via CONNECT
            return None
        return self.parent.open(req, timeout=req.timeout)
