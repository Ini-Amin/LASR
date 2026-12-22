"""Tests for DNS resolution and private-network guard."""
from __future__ import annotations

import json
import socket

import pytest

from lasr.network_guard import NetworkGuard
from lasr.proxy import RecordingProxy
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


def _scope(*hosts: str) -> HuntScope:
    return HuntScope.build(hosts[0], list(hosts[1:]))


class _Lab:
    def __init__(self, body: bytes = b"lab-ok"):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        lab = self
        lab.paths: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.paths.append(self.path)
                if self.path == "/redirect-internal":
                    self.send_response(302)
                    self.send_header("Location", "http://internal.example/")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture()
def lab():
    instance = _Lab()
    yield instance
    instance.close()


def _events(store: EventStore, event_type: str) -> list[dict]:
    rows = store._db.execute(
        "SELECT payload_json FROM events WHERE event_type = ? ORDER BY seq",
        (event_type,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def test_guard_blocks_hostname_resolving_private_and_loopback():
    scope = _scope("https://lab.example")
    for address in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "::1"):
        guard = NetworkGuard(resolver=lambda _host, _port, addr=address: [addr])
        assert guard.check("lab.example", 443, scope=scope) == (
            False, "private_address_blocked")


def test_guard_allows_public_resolution_and_public_literal():
    scope = _scope("https://lab.example")
    guard = NetworkGuard(resolver=lambda _h, _p: ["93.184.216.34"])
    assert guard.check("lab.example", 443, scope=scope) == (True, "")
    assert guard.check("93.184.216.34", 443, scope=scope) == (True, "")


def test_guard_blocks_mixed_resolution_with_any_private_address():
    scope = _scope("https://lab.example")
    guard = NetworkGuard(
        resolver=lambda _h, _p: ["93.184.216.34", "192.168.1.10"])
    assert guard.check("lab.example", 443, scope=scope) == (
        False, "private_address_blocked")


def test_guard_fails_closed_on_resolution_failure():
    scope = _scope("https://missing.example")
    def _fail(_host, _port):
        raise OSError("NXDOMAIN")
    guard = NetworkGuard(resolver=_fail)
    assert guard.check("missing.example", 443, scope=scope) == (
        False, "dns_resolution_failed")
    assert guard.check("missing.example", 443, scope=scope) != (True, "")


def test_guard_allows_explicitly_scoped_loopback_literal_only():
    scope = _scope("http://127.0.0.1:9999", "other.example")
    guard = NetworkGuard(resolver=lambda _h, _p: ["93.184.216.34"])
    assert guard.check("127.0.0.1", 9999, scope=scope) == (True, "")
    assert guard.check("127.0.0.1", 9999, scope=_scope("other.example")) == (
        False, "private_address_blocked")
    assert guard.check("127.0.0.2", 9999, scope=scope) == (
        False, "private_address_blocked")


def test_guard_allow_private_override_skips_blocking():
    guard = NetworkGuard(resolver=lambda _h, _p: ["127.0.0.1"],
                         allow_private=True)
    assert guard.check("localhost", 80, scope=_scope("localhost")) == (True, "")


def test_http_request_blocks_private_resolution_before_connecting(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    guard = NetworkGuard(resolver=lambda _h, _p: ["10.0.0.5"])
    tools = ToolExecutor(store=store, run_id="r-net", workspace=tmp_path / "ws",
                         scope=_scope("https://lab.example"),
                         network_guard=guard, approver=lambda _req: True)
    try:
        result = tools.execute("http_request", {
            "method": "GET", "url": "https://lab.example/admin"})
        assert result["error"] == "private_address_blocked"
        blocked = _events(store, "hunt.network_blocked")
        assert blocked and blocked[0]["host"] == "lab.example"
        assert blocked[0]["reason"] == "private_address_blocked"
    finally:
        store.close()


def test_http_request_blocks_dns_failure(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    def _fail(_h, _p):
        raise OSError("no such host")
    tools = ToolExecutor(
        store=store, run_id="r-dns", workspace=tmp_path / "ws",
        scope=_scope("https://missing.example"),
        approver=lambda _req: True,
        network_guard=NetworkGuard(resolver=_fail))
    try:
        result = tools.execute("http_request", {
            "method": "GET", "url": "https://missing.example/"})
        assert result["error"] == "dns_resolution_failed"
        assert _events(store, "hunt.network_blocked")
    finally:
        store.close()


def test_explicit_loopback_literal_in_scope_still_reaches_lab(tmp_path, lab):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="r-lab",
                         workspace=tmp_path / "ws", scope=_scope(lab.base))
    try:
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/ok"})
        assert result["status"] == 200
        assert result["evidence_sha256"]
        assert lab.paths == ["/ok"]
    finally:
        store.close()


def test_redirect_to_private_resolved_host_is_blocked(tmp_path, lab):
    store = EventStore(tmp_path / "lasr.db")

    def _resolve(host, port):
        if host == "internal.example":
            return ["10.0.0.5"]
        return ["93.184.216.34"]

    tools = ToolExecutor(
        store=store, run_id="r-redirect", workspace=tmp_path / "ws",
        scope=_scope(lab.base, "internal.example"),
        approver=lambda _req: True,
        network_guard=NetworkGuard(resolver=_resolve))
    try:
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/redirect-internal",
            "follow_redirects": True})
        assert result.get("status") == 302
        assert result.get("error") in (None, "request_failed")
        blocked = _events(store, "hunt.network_blocked")
        assert blocked and blocked[0]["host"] == "internal.example"
        assert blocked[0]["reason"] == "private_address_blocked"
        assert lab.paths == ["/redirect-internal"]
    finally:
        store.close()


def test_fetch_source_blocks_private_resolution(tmp_path):
    from lasr.knowledge import SourceEntry, SourceIndex

    store = EventStore(tmp_path / "lasr.db")
    index = SourceIndex.from_entries([
        SourceEntry(name="internal", bug_class="xss", use="test source",
                    when_used="python", source_url="https://lab.example/doc",
                    sha256="a" * 64, license="CC0", attribution="test")])
    tools = ToolExecutor(
        store=store, run_id="r-src", workspace=tmp_path / "ws",
        scope=_scope("https://lab.example"), source_index=index,
        approver=lambda _req: True,
        network_guard=NetworkGuard(
            resolver=lambda _h, _p: ["127.0.0.1"]))
    try:
        result = tools.execute("fetch_source", {"name": "internal"})
        assert result["error"] == "private_address_blocked"
        assert _events(store, "hunt.network_blocked")
    finally:
        store.close()


def _proxy_raw(proxy_url: str, request_line: str) -> tuple[int, dict]:
    from urllib.parse import urlsplit
    parsed = urlsplit(proxy_url)
    with socket.create_connection((parsed.hostname, parsed.port),
                                  timeout=5) as sock:
        sock.sendall((request_line + "\r\nHost: internal.example\r\n"
                      "Connection: close\r\n\r\n").encode("ascii"))
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        status = int(head.split(b" ", 2)[1])
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value.strip())
        while len(body) < length:
            chunk = sock.recv(4096)
            if not chunk:
                break
            body += chunk
        return status, json.loads(body.decode("utf-8") or "{}")


def test_proxy_connect_and_http_block_private_resolution(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    scope = _scope("internal.example")
    proxy = RecordingProxy(
        store=store, run_id="proxy-guard", scope=scope,
        identify=("X-Bug-Bounty", "Ini-Amin"),
        network_guard=NetworkGuard(
            resolver=lambda _h, _p: ["10.0.0.5"])).start()
    try:
        status, payload = _proxy_raw(
            proxy.url, "CONNECT internal.example:443 HTTP/1.1")
        assert status == 403
        assert payload["error"] == "private_address_blocked"
        status, payload = _proxy_raw(
            proxy.url, "GET http://internal.example/ HTTP/1.1")
        assert status == 403
        assert payload["error"] == "private_address_blocked"
        denied = _events(store, "proxy.denied")
        assert len(denied) == 2
        assert all(item["error"] == "private_address_blocked"
                   for item in denied)
    finally:
        proxy.close()
        store.close()


def test_proxy_loopback_literal_scope_still_allowed(tmp_path, lab):
    import urllib.request
    from lasr.proxy import ForcedProxyHandler

    store = EventStore(tmp_path / "lasr.db")
    proxy = RecordingProxy(
        store=store, run_id="proxy-lab", scope=_scope(lab.base),
        identify=("X-Bug-Bounty", "Ini-Amin")).start()
    try:
        opener = urllib.request.build_opener(
            ForcedProxyHandler(proxy.url))
        with opener.open(lab.base + "/via-proxy", timeout=10) as response:
            assert response.status == 200
            assert response.read() == b"lab-ok"
    finally:
        proxy.close()
        store.close()

def test_guard_allows_explicitly_scoped_localhost():
    scope = _scope("http://localhost:9999")
    guard = NetworkGuard(resolver=lambda _h, _p: ["127.0.0.1"])
    assert guard.check("localhost", 9999, scope=scope) == (True, "")
    assert guard.check("localhost", 9999, scope=_scope("other.example")) == (
        False, "private_address_blocked")

def test_http_request_pins_resolved_address_against_dns_rebinding(tmp_path, lab, monkeypatch):
    calls = []

    def resolver(host, port):
        calls.append(host)
        if len(calls) == 1:
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    real_getaddrinfo = socket.getaddrinfo

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if str(host).rstrip(".") == "rebind.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("127.0.0.1", int(port)))]
        return real_getaddrinfo(host, port, *args[:1] if args else (), **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(
        store=store, run_id="r-pin", workspace=tmp_path / "ws",
        scope=_scope(f"http://rebind.test:{lab.port}"),
        approver=lambda _req: True,
        network_guard=NetworkGuard(resolver=resolver))
    try:
        result = tools.execute("http_request", {
            "method": "GET", "url": f"http://rebind.test:{lab.port}/"})
        assert result["error"] == "private_address_blocked"
        assert lab.paths == []
        blocked = _events(store, "hunt.network_blocked")
        assert blocked and blocked[-1]["reason"] == "private_address_blocked"
        assert calls == ["rebind.test", "rebind.test"]
    finally:
        store.close()

def test_http_request_localhost_in_scope_reaches_lab(tmp_path, lab):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(
        store=store, run_id="r-localhost", workspace=tmp_path / "ws",
        scope=_scope(lab.base, "localhost"))
    try:
        result = tools.execute("http_request", {
            "method": "GET", "url": f"http://localhost:{lab.port}/ok"})
        assert result["status"] == 200, result
        assert lab.paths == ["/ok"]
    finally:
        store.close()
