"""Tests for the stdlib SOCKS5 client and proxy-pool SOCKS/Tor support."""
from __future__ import annotations

import socket
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest

from lasr.proxy_pool import ProxyPool
from lasr.socks_proxy import (DEFAULT_TOR_PROXY_URL, Socks5Error,
                              Socks5Proxy, is_socks_proxy_url,
                              normalize_socks_url, parse_socks_url,
                              socks5_connect)
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    """Loopback HTTP target returning its request path."""

    def __init__(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = ("through socks: " + self.path).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _FakeSocks5:
    """Minimal RFC 1928 SOCKS5 CONNECT server with optional RFC 1929 auth."""

    def __init__(self, *, require_auth: tuple[str, str] | None = None,
                 fail_reply: int | None = None):
        self.require_auth = require_auth
        self.fail_reply = fail_reply
        self.connections: list[dict] = []
        fake = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                conn = self.request
                try:
                    version, nmethods = conn.recv(2)
                    methods = conn.recv(nmethods)
                    if version != 5:
                        return
                    authenticated = False
                    if fake.require_auth and 2 in methods:
                        conn.sendall(b"\x05\x02")
                        _ver, ulen = conn.recv(1), None
                        ulen = conn.recv(1)[0]
                        user = conn.recv(ulen)
                        plen = conn.recv(1)[0]
                        password = conn.recv(plen)
                        ok = (user.decode() == fake.require_auth[0]
                              and password.decode() == fake.require_auth[1])
                        conn.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
                        if not ok:
                            return
                        authenticated = True
                    elif fake.require_auth:
                        conn.sendall(b"\x05\xff")
                        return
                    else:
                        conn.sendall(b"\x05\x00")
                    head = conn.recv(4)
                    if len(head) < 4:
                        return
                    _ver, _cmd, _rsv, atyp = head
                    if atyp == 1:
                        host = socket.inet_ntoa(conn.recv(4))
                    elif atyp == 3:
                        length = conn.recv(1)[0]
                        host = conn.recv(length).decode("idna")
                    elif atyp == 4:
                        host = socket.inet_ntop(socket.AF_INET6, conn.recv(16))
                    else:
                        return
                    port = struct.unpack("!H", conn.recv(2))[0]
                    fake.connections.append({"atyp": atyp, "host": host,
                                              "port": port,
                                              "auth": authenticated})
                    if fake.fail_reply is not None:
                        conn.sendall(b"\x05" + bytes([fake.fail_reply])
                                      + b"\x00\x01" + socket.inet_aton("0.0.0.0")
                                      + struct.pack("!H", 0))
                        return
                    upstream = socket.create_connection((host, port))
                    conn.sendall(b"\x05\x00\x00\x01"
                                  + socket.inet_aton("127.0.0.1")
                                  + struct.pack("!H", 0))

                    def _pipe(src, dst):
                        try:
                            while True:
                                chunk = src.recv(65536)
                                if not chunk:
                                    break
                                dst.sendall(chunk)
                        except OSError:
                            pass
                        finally:
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass

                    client_to_upstream = threading.Thread(
                        target=_pipe, args=(conn, upstream), daemon=True)
                    upstream_to_client = threading.Thread(
                        target=_pipe, args=(upstream, conn), daemon=True)
                    client_to_upstream.start()
                    upstream_to_client.start()
                    client_to_upstream.join(timeout=10)
                    upstream_to_client.join(timeout=10)
                    upstream.close()
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        class _Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = _Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    @property
    def url(self) -> str:
        return f"socks5h://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.mark.parametrize("raw,expected", [
    ("tor", DEFAULT_TOR_PROXY_URL),
    ("tor://", "socks5h://127.0.0.1:9050"),
    ("tor://127.0.0.1:9150", "socks5h://127.0.0.1:9150"),
    ("TOR://127.0.0.1:9050", "socks5h://127.0.0.1:9050"),
    ("socks5://host.test", "socks5://host.test:1080"),
    ("socks5h://user:pass@host.test:1081",
     "socks5h://user:pass@host.test:1081"),
    ("http://proxy.test:8080", "http://proxy.test:8080"),
])
def test_normalize_socks_url(raw, expected):
    assert normalize_socks_url(raw) == expected


def test_parse_socks_url_and_detection():
    assert is_socks_proxy_url("socks5h://127.0.0.1:9050") is True
    assert is_socks_proxy_url("tor://") is True
    assert is_socks_proxy_url("http://127.0.0.1:8080") is False
    proxy = parse_socks_url("socks5h://u:p@127.0.0.1:9050")
    assert proxy == Socks5Proxy(host="127.0.0.1", port=9050, username="u",
                                 password="p", remote_dns=True)
    with pytest.raises(ValueError):
        parse_socks_url("http://127.0.0.1:8080")


def test_socks5_connect_ipv4_and_remote_dns():
    lab = _Lab()
    socks = _FakeSocks5()
    try:
        sock = socks5_connect(
            Socks5Proxy("127.0.0.1", socks.port), "127.0.0.1", lab.port,
            timeout=5)
        try:
            sock.sendall(
                b"GET /ipv4 HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        finally:
            sock.close()
        assert b"through socks: /ipv4" in data
        assert socks.connections[-1]["atyp"] == 1
        assert socks.connections[-1]["port"] == lab.port
        # Domain name goes to the proxy with ATYP 3 (remote DNS).
        sock = socks5_connect(
            Socks5Proxy("127.0.0.1", socks.port), "localhost", lab.port,
            timeout=5)
        try:
            sock.sendall(
                b"GET /domain HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        finally:
            sock.close()
        assert b"through socks: /domain" in data
        assert socks.connections[-1]["atyp"] == 3
        assert socks.connections[-1]["host"] == "localhost"
    finally:
        socks.close()
        lab.close()


def test_socks5_connect_authenticates_and_reports_failures():
    lab = _Lab()
    socks = _FakeSocks5(require_auth=("user", "pass"))
    try:
        sock = socks5_connect(
            Socks5Proxy("127.0.0.1", socks.port, "user", "pass"),
            "127.0.0.1", lab.port, timeout=5)
        sock.close()
        assert socks.connections[-1]["auth"] is True
        with pytest.raises(Socks5Error):
            socks5_connect(Socks5Proxy("127.0.0.1", socks.port, "user",
                                        "wrong"), "127.0.0.1", lab.port,
                            timeout=5)
    finally:
        socks.close()
        lab.close()
    failed = _FakeSocks5(fail_reply=5)
    try:
        with pytest.raises(Socks5Error) as excinfo:
            socks5_connect(Socks5Proxy("127.0.0.1", failed.port), "127.0.0.1",
                            9, timeout=5)
        assert "connection refused" in str(excinfo.value)
    finally:
        failed.close()


def test_proxy_pool_normalizes_tor_and_marks_kind(tmp_path):
    pool = ProxyPool.from_value([
        "tor://", "socks5://user:pass@127.0.0.2:1080",
        "http://127.0.0.3:8080"])
    kinds = [(item.url, item.kind) for item in pool.endpoints]
    assert kinds == [
        ("socks5h://127.0.0.1:9050", "socks5"),
        ("socks5://user:pass@127.0.0.2:1080", "socks5"),
        ("http://127.0.0.3:8080", "http"),
    ]
    snapshot = pool.snapshot()
    assert [e["kind"] for e in snapshot["endpoints"]] == [
        "socks5", "socks5", "http"]
    # credentials are redacted in the snapshot
    assert "user:pass" not in str(snapshot)


def test_http_request_routes_through_socks_proxy_pool(tmp_path):
    lab = _Lab()
    socks = _FakeSocks5()
    try:
        store = EventStore(tmp_path / "lasr.db")
        pool = ProxyPool.from_value([socks.url])
        tools = ToolExecutor(
            store=store, run_id="socks", workspace=tmp_path / "ws",
            scope=HuntScope.build(lab.base), proxy_pool=pool)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/via-socks"})
        assert result.get("status") == 200, result
        assert result.get("body") == "through socks: /via-socks"
        assert result["_proxy"]["url"] == socks.url
        assert socks.connections, "SOCKS proxy was not used"
        assert socks.connections[0]["port"] == lab.port
        store.close()
    finally:
        socks.close()
        lab.close()


def test_http_request_socks_proxy_out_of_scope_still_denied(tmp_path):
    lab = _Lab()
    socks = _FakeSocks5()
    try:
        store = EventStore(tmp_path / "lasr.db")
        pool = ProxyPool.from_value([socks.url])
        tools = ToolExecutor(
            store=store, run_id="socks-scope", workspace=tmp_path / "ws",
            scope=HuntScope.build("http://127.0.0.1:9"), proxy_pool=pool)
        result = tools.execute("http_request", {
            "method": "GET", "url": f"http://localhost:{lab.port}/out-of-scope"})
        assert result.get("error") == "out_of_scope"
        assert socks.connections == []
        store.close()
    finally:
        socks.close()
        lab.close()
