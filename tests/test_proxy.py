"""Hermetic tests for the loopback traffic-recording proxy pipeline."""
from __future__ import annotations

import json
import shutil
import socket
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.proxy import ForcedProxyHandler, RecordingProxy, redact_headers
from lasr.runtime_security import NeverList
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self, body: bytes = b"hello proxy", status: int = 200):
        self.body = body
        self.status = status
        self.requests: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                lab.requests.append({
                    "method": self.command, "path": self.path,
                    "headers": dict(self.headers), "body": raw})
                payload = lab.body
                if self.path.startswith("/big"):
                    payload = b"x" * 500
                self.send_response(lab.status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Set-Cookie", "session=topsecret")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = _handle
            do_POST = _handle
            do_HEAD = _handle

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


def _proxy_request(proxy_url: str, url: str, *, method: str = "GET",
                   headers: dict[str, str] | None = None,
                   body: bytes | None = None):
    opener = urllib.request.build_opener(ForcedProxyHandler(proxy_url))
    request = urllib.request.Request(url, data=body, headers=headers or {},
                                     method=method)
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def test_proxy_records_redacted_exchange_and_injects_header(tmp_path, lab, monkeypatch):
    monkeypatch.setenv("LAB_TEST_API_KEY", "operator-secret-value-123")
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(lab.base)
    proxy = RecordingProxy(store=store, run_id="proxy-test", scope=scope,
                           identify=("X-Bug-Bounty", "Ini-Amin")).start()
    try:
        status, _, body = _proxy_request(
            proxy.url, lab.base + "/hello?x=1",
            headers={"Authorization": "Bearer secret-token",
                     "X-Bug-Bounty": "spoofed",
                     "X-Custom": "operator-secret-value-123"})
        assert status == 200
        assert body == b"hello proxy"
        assert lab.requests[-1]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
        assert lab.requests[-1]["path"] == "/hello?x=1"
        assert proxy.stats()["requests"] == 1
        assert proxy.stats()["responses"] == 1

        requests = _events(store, "proxy.request")
        responses = _events(store, "proxy.response")
        assert len(requests) == 1 and len(responses) == 1
        recorded = requests[0]
        assert recorded["headers"]["Authorization"] == "[REDACTED]"
        assert recorded["headers"]["X-Bug-Bounty"] == "Ini-Amin"
        assert recorded["headers"]["X-Custom"] == "[REDACTED]"
        assert recorded["body_sha256"] == ""
        assert responses[0]["headers"]["Set-Cookie"] == "[REDACTED]"
        assert responses[0]["body_sha256"] == store.put_evidence(
            b"hello proxy", "text/plain")
        assert responses[0]["status"] == 200
        assert responses[0]["truncated"] is False
    finally:
        proxy.close()
        store.close()


def test_proxy_denies_out_of_scope_and_never_list_hosts(tmp_path, lab):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(lab.base)
    proxy = RecordingProxy(store=store, run_id="proxy-test", scope=scope,
                           identify=("X-Bug-Bounty", "Ini-Amin")).start()
    try:
        status, _, body = _proxy_request(proxy.url, "http://out-of-scope.example/")
        assert status == 403
        assert json.loads(body)["error"] == "out_of_scope"
        denied = _events(store, "proxy.denied")
        assert denied[-1]["error"] == "out_of_scope"
        assert denied[-1]["host"] == "out-of-scope.example"
        assert lab.requests == []
    finally:
        proxy.close()

    never = NeverList(hosts=("127.0.0.1",))
    proxy = RecordingProxy(store=store, run_id="proxy-test", scope=scope,
                           identify=("X-Bug-Bounty", "Ini-Amin"),
                           never_list=never).start()
    try:
        status, _, body = _proxy_request(proxy.url, lab.base + "/blocked")
        assert status == 403
        assert json.loads(body)["error"] == "never_list_violation"
        assert _events(store, "proxy.denied")[-1]["error"] == "never_list_violation"
        assert lab.requests == []
    finally:
        proxy.close()
        store.close()


def test_proxy_connect_tunnel_records_metadata(tmp_path, lab):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(lab.base)
    proxy = RecordingProxy(store=store, run_id="proxy-test", scope=scope,
                           identify=("X-Bug-Bounty", "Ini-Amin")).start()
    try:
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        try:
            sock.sendall(
                f"CONNECT 127.0.0.1:{lab.port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{lab.port}\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                assert chunk
                head += chunk
            assert head.startswith(b"HTTP/1.1 200")
            sock.sendall(
                f"GET /tunnel HTTP/1.1\r\nHost: 127.0.0.1:{lab.port}\r\n"
                "Connection: close\r\n\r\n".encode())
            raw = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
            assert b"hello proxy" in raw
        finally:
            sock.close()
        # Wait briefly for the tunnel close event to be appended.
        for _ in range(50):
            if _events(store, "proxy.tunnel_closed"):
                break
            import time
            time.sleep(0.02)
        started = _events(store, "proxy.tunnel_started")
        closed = _events(store, "proxy.tunnel_closed")
        assert started and started[0]["host"] == "127.0.0.1"
        assert started[0]["port"] == lab.port
        assert closed and closed[0]["bytes_client_to_upstream"] > 0
        assert closed[0]["bytes_upstream_to_client"] > 0
        assert closed[0]["truncated"] is False
        assert proxy.stats()["tunnels"] == 1
    finally:
        proxy.close()
        store.close()


def test_proxy_body_truncation_request_limit_and_loopback_only(tmp_path, lab):
    with pytest.raises(ValueError):
        RecordingProxy(store=None, run_id="x", scope=HuntScope.build(lab.base),
                       identify=("X-Bug-Bounty", "Ini-Amin"), host="0.0.0.0")
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(lab.base)
    proxy = RecordingProxy(store=store, run_id="proxy-test", scope=scope,
                           identify=("X-Bug-Bounty", "Ini-Amin"),
                           max_body_bytes=10).start()
    try:
        status, _, body = _proxy_request(proxy.url, lab.base + "/big")
        assert status == 200
        assert body == b"x" * 10
        response = _events(store, "proxy.response")[-1]
        assert response["truncated"] is True
        assert response["body_bytes"] == 10
        assert response["body_sha256"] == store.put_evidence(b"x" * 10, "text/plain")

        status, _, body = _proxy_request(
            proxy.url, lab.base + "/post", method="POST", body=b"y" * 20)
        assert status == 413
        assert json.loads(body)["error"] == "request_too_large"
        assert _events(store, "proxy.denied")[-1]["error"] == "request_too_large"
    finally:
        proxy.close()
        store.close()


def test_tool_executor_routes_http_and_shell_through_proxy(tmp_path, lab):
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(lab.base)
    proxy = RecordingProxy(store=store, run_id="proxy-test", scope=scope,
                           identify=("X-Bug-Bounty", "Ini-Amin")).start()
    tools = ToolExecutor(store=store, run_id="proxy-test",
                         workspace=tmp_path / "ws", scope=scope,
                         proxy_url=proxy.url)
    try:
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/via-tool"})
        assert result["status"] == 200
        assert result["body"] == "hello proxy"
        assert lab.requests[-1]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
        assert proxy.stats()["requests"] == 1

        if shutil.which("curl"):
            shell = tools.execute("shell", {
                "command": f"curl -s {lab.base}/via-shell"})
            assert shell["exit_code"] == 0, shell
            assert "hello proxy" in shell["stdout"]
            assert proxy.stats()["requests"] == 2
            assert lab.requests[-1]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
        assert len(_events(store, "proxy.request")) == proxy.stats()["requests"]
    finally:
        proxy.close()
        store.close()


def test_redact_headers_handles_mapping_and_pairs():
    cleaned = redact_headers([("Cookie", "a=b"), ("X-Test", "plain")])
    assert cleaned == {"Cookie": "[REDACTED]", "X-Test": "plain"}
    assert redact_headers({"Proxy-Authorization": "Basic x"}) == {
        "Proxy-Authorization": "[REDACTED]"}


def _openssl_cert(tmp_path, name, host, ca=None):
    import subprocess as _sp
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    key, crt = d / "key.pem", d / "crt.pem"
    if ca is None:
        _sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", str(key), "-out", str(crt), "-days", "3650",
                 "-nodes", "-subj", f"/CN={host}",
                 "-addext", f"subjectAltName=IP:{host}"],
                check=True, capture_output=True, timeout=60)
        return crt, key
    ca_crt, ca_key = ca
    csr, ext = d / "req.csr", d / "ext.cnf"
    ext.write_text(f"subjectAltName=IP:{host}\n", encoding="utf-8")
    _sp.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(csr), "-subj", f"/CN={host}"],
            check=True, capture_output=True, timeout=60)
    _sp.run(["openssl", "x509", "-req", "-in", str(csr),
             "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
             "-out", str(crt), "-days", "3650", "-extfile", str(ext)],
            check=True, capture_output=True, timeout=60)
    return crt, key


def test_proxy_mitm_records_https_exchanges(tmp_path):
    import ssl as _ssl
    if not shutil.which("openssl"):
        pytest.skip("openssl unavailable")
    # Upstream TLS lab (self-signed CA) echoing the request body.
    up_crt, up_key = _openssl_cert(tmp_path, "upstream", "127.0.0.1")
    seen = {}

    class EchoHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            seen["body"] = self.rfile.read(length) if length else b""
            payload = b"echo:" + seen["body"]
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), EchoHandler)
    upstream.daemon_threads = True
    up_port = upstream.server_address[1]
    ctx_up = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx_up.load_cert_chain(str(up_crt), str(up_key))
    upstream.socket = ctx_up.wrap_socket(upstream.socket, server_side=True)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(f"https://127.0.0.1:{up_port}")
    ca_dir = tmp_path / "mitm-ca"
    proxy = RecordingProxy(
        store=store, run_id="mitm-test", scope=scope,
        identify=("X-Bug-Bounty", "Ini-Amin"),
        mitm=True, mitm_ca_dir=ca_dir, mitm_upstream_ca_file=up_crt).start()
    try:
        ca_crt, _ca_key = proxy._mitm_ca()
        ctx = _ssl.create_default_context(cafile=str(ca_crt))
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        try:
            sock.sendall(
                f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{up_port}\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                assert chunk
                head += chunk
            assert head.startswith(b"HTTP/1.1 200")
            tls = ctx.wrap_socket(sock, server_hostname="127.0.0.1")
            try:
                body = b"secret-payload-123"
                tls.sendall(
                    b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Content-Type: text/plain\r\n"
                    b"Content-Length: " + str(len(body)).encode() +
                    b"\r\nConnection: close\r\n\r\n" + body)
                raw = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            finally:
                tls.close()
        finally:
            sock.close()
        assert b"echo:secret-payload-123" in raw
        for _ in range(100):
            if _events(store, "proxy.request"):
                break
            import time
            time.sleep(0.02)
        requests = _events(store, "proxy.request")
        responses = _events(store, "proxy.response")
        assert requests and requests[0]["method"] == "POST"
        assert requests[0]["body_bytes"] == len(b"secret-payload-123")
        assert requests[0]["body_sha256"]
        assert responses and responses[0]["status"] == 200
        assert seen.get("body") == b"secret-payload-123"
    finally:
        proxy.close()
        upstream.shutdown()
        upstream.server_close()
        store.close()


def test_proxy_relax_csp_strips_header_plain_http(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            payload = b"csp-page"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(f"http://127.0.0.1:{server.server_address[1]}")
    plain = RecordingProxy(
        store=store, run_id="csp-plain", scope=scope,
        identify=("X-Bug-Bounty", "Ini-Amin")).start()
    relaxed = RecordingProxy(
        store=store, run_id="csp-relaxed", scope=scope,
        identify=("X-Bug-Bounty", "Ini-Amin"), relax_csp=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        _s1, h1, _b1 = _proxy_request(plain.url, base + "/page")
        assert any(k.lower() == "content-security-policy" for k in h1)
        _s2, h2, b2 = _proxy_request(relaxed.url, base + "/page")
        assert b2 == b"csp-page"
        assert not any(k.lower() == "content-security-policy" for k in h2)
    finally:
        plain.close()
        relaxed.close()
        server.shutdown()
        server.server_close()
        store.close()


def test_proxy_mitm_relax_strips_csp_https(tmp_path):
    import ssl as _ssl
    if not shutil.which("openssl"):
        pytest.skip("openssl unavailable")
    up_crt, up_key = _openssl_cert(tmp_path, "upstream-csp", "127.0.0.1")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            payload = b"mitm-csp-page"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header(
                "Content-Security-Policy", "default-src 'self'")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    upstream.daemon_threads = True
    up_port = upstream.server_address[1]
    ctx_up = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx_up.load_cert_chain(str(up_crt), str(up_key))
    upstream.socket = ctx_up.wrap_socket(upstream.socket, server_side=True)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build(f"https://127.0.0.1:{up_port}")
    ca_dir = tmp_path / "mitm-ca-relax"
    proxy = RecordingProxy(
        store=store, run_id="mitm-csp-test", scope=scope,
        identify=("X-Bug-Bounty", "Ini-Amin"),
        mitm=True, mitm_ca_dir=ca_dir, mitm_upstream_ca_file=up_crt, relax_csp=True).start()
    try:
        ca_crt, _ca_key = proxy._mitm_ca()
        ctx = _ssl.create_default_context(cafile=str(ca_crt))
        sock = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        try:
            sock.sendall(
                f"CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{up_port}\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(1024)
                assert chunk
                head += chunk
            assert head.startswith(b"HTTP/1.1 200")
            tls = ctx.wrap_socket(sock, server_hostname="127.0.0.1")
            try:
                tls.sendall(
                    b"GET /page HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Connection: close\r\n\r\n")
                raw = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            finally:
                tls.close()
        finally:
            sock.close()
        assert b"mitm-csp-page" in raw
        assert b"content-security-policy" not in raw.lower()
        for _ in range(100):
            if _events(store, "proxy.request"):
                break
            import time
            time.sleep(0.02)
        requests = _events(store, "proxy.request")
        assert requests and requests[0]["method"] == "GET"
        assert requests[0]["url"].endswith("/page")
    finally:
        proxy.close()
        upstream.shutdown()
        upstream.server_close()
        store.close()
