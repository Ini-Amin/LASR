"""Loopback egress allowlist proxy with pinned connections and audit events.

Clean-room concept from the OpenHack egress proxy scan notes (AGPL-3.0); no
upstream code copied. The proxy never resolves or connects to a host that is
not in both the explicit allowlist and NetworkGuard/scope checks, and every
decision is recorded in the event ledger.
"""
from __future__ import annotations

import http.client
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .network_guard import NetworkBlockedError, NetworkGuard


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6

MAX_TUNNEL_BYTES = 8 * 1024 * 1024
MAX_RESPONSE_BYTES = 1_000_000
HOP_BY_HOP = frozenset({
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "proxy-connection",
})


def _normalize_host(value: Any) -> str:
    host = str(value or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


class EgressAllowlist:
    """Exact hosts plus optional ``*.suffix`` patterns; empty means deny all."""

    def __init__(self, hosts: Any = ()):
        entries = [hosts] if isinstance(hosts, str) else list(hosts or ())
        self.exact: set[str] = set()
        self.suffixes: tuple[str, ...] = ()
        for item in entries:
            host = _normalize_host(item)
            if not host or host == "*":
                continue
            if host.startswith("*.") and len(host) > 2:
                self.suffixes = tuple(sorted(set((*self.suffixes, host[1:]))))
            else:
                self.exact.add(host)

    def allows(self, host: Any) -> bool:
        value = _normalize_host(host)
        if not value:
            return False
        return value in self.exact or any(
            value.endswith(suffix) for suffix in self.suffixes)

    def to_dict(self) -> dict[str, Any]:
        return {"exact": sorted(self.exact), "wildcard_suffixes": list(self.suffixes)}


class EgressProxy:
    """Bounded HTTP/CONNECT proxy; constructed with ``start()`` / ``close()``."""

    def __init__(self, *, store: Any, run_id: str,
                 allowlist: EgressAllowlist,
                 guard: NetworkGuard | None = None,
                 scope: Any = None,
                 max_response_bytes: int = MAX_RESPONSE_BYTES):
        self.store = store
        self.run_id = run_id
        self.allowlist = allowlist
        self.guard = guard or NetworkGuard()
        self.scope = scope
        self.max_response_bytes = max(1, int(max_response_bytes))
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def authorize(self, host: str, port: int | None = None) -> tuple[bool, str]:
        clean = _normalize_host(host)
        if not self.allowlist.allows(clean):
            return False, "egress_host_not_allowed"
        try:
            allowed, reason = self.guard.check(clean, port, scope=self.scope)
        except Exception as exc:
            return False, f"egress_guard_error:{type(exc).__name__}"
        return (True, "allowed") if allowed else (False, reason or "egress_guard_denied")

    def connect_pinned(self, host: str, port: int) -> socket.socket:
        allowed, reason = self.authorize(host, port)
        if not allowed:
            raise NetworkBlockedError(reason)
        return self.guard.connect_pinned(host, port, scope=self.scope,
                                         timeout=10.0)

    def _record(self, decision: str, host: str, port: int | None,
                reason: str, *, method: str = "") -> None:
        try:
            self.store.append("egress.decision", {
                "run_id": self.run_id, "decision": decision,
                "host": _normalize_host(host), "port": port,
                "reason": reason, "method": method})
        except Exception:
            pass

    def start(self, *, host: str = "127.0.0.1", port: int = 0) -> "EgressProxy":
        if host not in {"127.0.0.1", "::1"}:
            raise ValueError("egress proxy must bind loopback only")
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _deny(self, code: int, reason: str, host: str,
                      port: int | None, method: str) -> None:
                owner._record("deny", host, port, reason, method=method)
                body = json.dumps({"error": reason}).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_CONNECT(self):
                try:
                    target = urlsplit("http://" + self.path)
                    host = _normalize_host(target.hostname)
                    port = 443 if target.port is None else target.port
                except ValueError:
                    self._deny(400, "invalid_connect_target", "", None, "CONNECT")
                    return
                if not host or not (1 <= port <= 65535):
                    self._deny(400, "invalid_connect_target", host, port, "CONNECT")
                    return
                allowed, reason = owner.authorize(host, port)
                if not allowed:
                    self._deny(403, reason, host, port, "CONNECT")
                    return
                try:
                    upstream = owner.connect_pinned(host, port)
                except Exception as exc:
                    owner._record("deny", host, port,
                                  f"connect_failed:{type(exc).__name__}",
                                  method="CONNECT")
                    self._deny(502, "connect_failed", host, port, "CONNECT")
                    return
                owner._record("allow", host, port, "allowed", method="CONNECT")
                self.send_response(200, "Connection Established")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                _tunnel(self.connection, upstream, MAX_TUNNEL_BYTES)
                try:
                    upstream.close()
                except OSError:
                    pass
                self.close_connection = True

            def _forward(self, method: str):
                parsed = urlsplit(self.path)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    self._deny(400, "absolute_form_required", "", None, method)
                    return
                host = _normalize_host(parsed.hostname)
                default_port = 443 if parsed.scheme == "https" else 80
                port = default_port if parsed.port is None else parsed.port
                if not (1 <= port <= 65535):
                    self._deny(400, "invalid_port", host, port, method)
                    return
                allowed, reason = owner.authorize(host, port)
                if not allowed:
                    self._deny(403, reason, host, port, method)
                    return
                length = 0
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    self._deny(400, "invalid_content_length", host, port, method)
                    return
                if length < 0 or length > owner.max_response_bytes:
                    self._deny(413, "request_too_large", host, port, method)
                    return
                request_body = self.rfile.read(length) if length else b""
                headers = {
                    key: value for key, value in self.headers.items()
                    if key.lower() not in HOP_BY_HOP}
                headers["Host"] = parsed.netloc
                conn = (http.client.HTTPSConnection(host, port, timeout=10.0)
                        if parsed.scheme == "https"
                        else http.client.HTTPConnection(host, port, timeout=10.0))
                # Connect directly to the validated host only, never through an
                # ambient proxy.
                try:
                    def pinned_connect(_address, _timeout=None, *_args, **_kwargs):
                        return owner.connect_pinned(host, port)
                    setattr(conn, "_create_connection", pinned_connect)
                    target_path = (parsed.path or "/") + (
                        f"?{parsed.query}" if parsed.query else "")
                    conn.request(method, target_path,
                                 body=request_body or None, headers=headers)
                    response = conn.getresponse()
                    body = response.read(owner.max_response_bytes + 1)
                except Exception as exc:
                    owner._record("deny", host, port,
                                  f"forward_failed:{type(exc).__name__}",
                                  method=method)
                    self._deny(502, "forward_failed", host, port, method)
                    return
                finally:
                    conn.close()
                if len(body) > owner.max_response_bytes:
                    owner._record("deny", host, port, "response_too_large",
                                  method=method)
                    self._deny(502, "response_too_large", host, port, method)
                    return
                owner._record("allow", host, port, "allowed", method=method)
                self.send_response(response.status, response.reason)
                for key, value in response.getheaders():
                    if key.lower() not in HOP_BY_HOP and key.lower() != "content-length":
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def do_GET(self):
                self._forward("GET")

            def do_HEAD(self):
                self._forward("HEAD")

            def do_POST(self):
                self._forward("POST")

            def do_OPTIONS(self):
                self._forward("OPTIONS")

            def do_PUT(self):
                self._forward("PUT")

            def do_DELETE(self):
                self._forward("DELETE")

            def do_PATCH(self):
                self._forward("PATCH")

        server_cls = (_IPv6ThreadingHTTPServer if ":" in host
                      else ThreadingHTTPServer)
        self._server = server_cls((host, port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)
        self._thread.start()
        return self

    @property
    def proxy_url(self) -> str:
        if self._server is None:
            raise RuntimeError("egress proxy is not started")
        raw_host, port = self._server.server_address[:2]
        host = raw_host.decode("ascii") if isinstance(raw_host, bytes) else str(raw_host)
        formatted = f"[{host}]" if ":" in host else host
        return f"http://{formatted}:{port}"

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


def _tunnel(client: socket.socket, upstream: socket.socket,
            max_bytes: int) -> None:
    """Bidirectional bounded byte relay for CONNECT tunnels."""
    import select
    client.settimeout(10.0)
    upstream.settimeout(10.0)
    total = 0
    sockets = [client, upstream]
    while total < max_bytes:
        try:
            readable, _, _ = select.select(sockets, [], [], 10.0)
        except (OSError, ValueError):
            break
        if not readable:
            break
        for sock in readable:
            peer = upstream if sock is client else client
            try:
                chunk = sock.recv(min(65_536, max_bytes - total))
            except (OSError, socket.timeout):
                return
            if not chunk:
                return
            total += len(chunk)
            try:
                peer.sendall(chunk)
            except OSError:
                return
