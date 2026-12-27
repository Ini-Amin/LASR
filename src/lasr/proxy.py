"""Loopback traffic-recording HTTP proxy pipeline.

The proxy records proxied HTTP request and response bodies as hash-bound
evidence and redacted metadata events. HTTPS CONNECT tunnels are relayed
without TLS interception and recorded as metadata (host, port, byte counts)
only. It binds loopback only, enforces the same scope allowlist and operator
identification header as the tools, and is a recording aid, not a sandbox.
"""
from __future__ import annotations

import http.client
import json
import select
import socket
import ssl
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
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
                 network_guard: Any = None):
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
            import os
            allow_private = os.environ.get(
                "LASR_ALLOW_PRIVATE_NETWORKS", "").strip().lower() in {
                    "1", "true", "yes", "on"}
            network_guard = NetworkGuard(allow_private=allow_private)
        self.network_guard = network_guard
        self.recorder = TrafficRecorder(store, run_id, max_body_bytes=self.max_body_bytes)
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def start(self) -> "RecordingProxy":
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
