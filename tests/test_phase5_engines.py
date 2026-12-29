"""Comprehensive unit & loopback E2E tests for Phase 5 LASR engines:
- Traffic ingest (HAR, Burp XML + XXE block, cURL, Playwright storageState)
  & PersistentSessionStore (0600, restart hydration)
- Autorize-in-LASR cross-actor replay_matrix (soft-200 & SPA noise filtering)
- Deterministic auth protocol verifier (JWT, OAuth2/OIDC, Cookie, CSRF, CORS)
- Pure-stdlib HTTP/2 single-packet burst, RFC 6455 WebSocket observer,
  and multipart/form-data upload in observe_http
- OOB correlator MCP bridge, BrowserTool MCP bridge, and Triager-Ready PoC
  packager (sanitized curl, Python replay, diff, triage gate, CVSS 3.1)
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import socket
import socketserver
import struct
import threading
from typing import Any

import pytest

from lasr.auth_verifier import (
    audit_cookies,
    audit_cors_endpoint,
    audit_oauth_authorize_url,
    check_csrf_tokens,
    cmd_auth_audit,
    inspect_jwt,
)
from lasr.cli import build_parser
from lasr.cli_ux import format_grouped_root_help
from lasr.concurrency_verifier import cmd_concurrency
from lasr.harness import HarnessAdapter, HarnessScopeError
from lasr.harness_mcp import HarnessMCPServer, TOOLS
from lasr.network_guard import NetworkGuard
from lasr.poc_packager import cmd_poc_package, package_triager_submission
from lasr.protocol_transport import (
    _H2_DATA,
    _H2_HEADERS,
    _H2_PREFACE,
    _H2_SETTINGS,
    _WS_GUID,
    _h2_frame,
    _ws_encode_frame,
    cmd_ws_observe,
    observe_websocket,
    run_h2_single_packet_sync,
)
from lasr.store import EventStore
from lasr.traffic_replay import (
    PersistentSessionStore,
    TrafficReplayError,
    cmd_replay_matrix,
    harvest_object_ids,
    import_burp_xml,
    import_curl,
    import_har,
    import_storage_state,
    run_replay_matrix,
)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_http_lab() -> tuple[_ThreadedHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json",
                  extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            if self.path == "/api/orders/ord_abc123":
                if not auth and "sid=" not in cookie:
                    self._send(403, json.dumps({"error": "unauthorized"}).encode())
                    return
                # Cross-actor parity (alice and bob both see alice's order)
                self._send(200, json.dumps({
                    "order_id": "ord_abc123",
                    "email": "alice@corp.test",
                    "balance": 5000,
                    "request_id": "req-999999999999999999999999",
                }).encode())
                return

            if self.path == "/api/soft-protected":
                if auth == "Bearer alice":
                    self._send(200, json.dumps({"secret_doc": "alpha", "email": "alice@corp.test"}).encode())
                else:
                    # Soft-200 error envelope -> must NOT trigger parity candidate
                    self._send(200, json.dumps({"ok": False, "error": "Access denied"}).encode())
                return

            if self.path == "/api/spa-fallback":
                if auth == "Bearer alice":
                    self._send(200, json.dumps({"plan": "enterprise", "email": "alice@corp.test"}).encode())
                else:
                    self._send(200, b'<!doctype html><html><body><div id="root"></div></body></html>', "text/html")
                return

            if self.path == "/api/admin/settings":
                if auth == "Bearer alice":
                    self._send(200, json.dumps({"feature": "enabled"}).encode())
                else:
                    self._send(403, json.dumps({"error": "forbidden"}).encode())
                return

            if self.path == "/api/cors-open":
                origin = self.headers.get("Origin", "")
                extra = {}
                if origin:
                    extra["Access-Control-Allow-Origin"] = origin
                    extra["Access-Control-Allow-Credentials"] = "true"
                self._send(200, json.dumps({"ok": True}).encode(), extra_headers=extra)
                return

            if self.path == "/api/oob-feed":
                self._send(200, json.dumps({"events": ["callback /oob-hit-marker"]}).encode())
                return

            self._send(404, json.dumps({"error": "not_found"}).encode())

        def do_PUT(self) -> None:
            if self.path == "/api/admin/settings":
                # Missing authz check on PUT method override!
                self._send(200, json.dumps({"updated": True}).encode())
                return
            self._send(404, b'{"error":"not_found"}')

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            if self.path == "/api/upload":
                ctype = self.headers.get("Content-Type", "")
                text = raw.decode("utf-8", errors="replace")
                self._send(200, json.dumps({
                    "is_multipart": ctype.startswith("multipart/form-data; boundary="),
                    "has_filename": 'filename="note.txt"' in text,
                    "has_field": 'name="title"' in text,
                    "has_body": "hello-multipart" in text,
                }).encode())
                return
            self._send(404, b'{"error":"not_found"}')

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _start_h2c_server() -> tuple[socket.socket, int, threading.Event]:
    """Minimal loopback cleartext HTTP/2 server responding 200 to every stream."""
    listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen.bind(("127.0.0.1", 0))
    listen.listen(8)
    port = listen.getsockname()[1]
    stop_evt = threading.Event()

    def _recv_n(conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def _serve_client(conn: socket.socket) -> None:
        conn.settimeout(3.0)
        try:
            preface = _recv_n(conn, len(_H2_PREFACE))
            if preface != _H2_PREFACE:
                return
            conn.sendall(_h2_frame(_H2_SETTINGS, 0, 0, b""))
            while not stop_evt.is_set():
                hdr = _recv_n(conn, 9)
                flen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
                ftype = hdr[3]
                fflags = hdr[4]
                sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
                _payload = _recv_n(conn, flen) if flen else b""
                if ftype == _H2_SETTINGS and not (fflags & 0x1):
                    conn.sendall(_h2_frame(_H2_SETTINGS, 0x1, 0, b""))
                elif ftype in (_H2_HEADERS, _H2_DATA) and (fflags & 0x1) and sid > 0:
                    # Static table index 8 = :status 200 (0x88)
                    conn.sendall(_h2_frame(_H2_HEADERS, 0x4, sid, b"\x88"))
                    body = json.dumps({"ok": True, "stream": sid}).encode("utf-8")
                    conn.sendall(_h2_frame(_H2_DATA, 0x1, sid, body))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop() -> None:
        listen.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = listen.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=_serve_client, args=(conn,), daemon=True).start()

    threading.Thread(target=_accept_loop, daemon=True).start()
    return listen, port, stop_evt


def _start_ws_server() -> tuple[socket.socket, int, threading.Event]:
    """Minimal loopback RFC 6455 WebSocket echo server with ping check."""
    listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listen.bind(("127.0.0.1", 0))
    listen.listen(8)
    port = listen.getsockname()[1]
    stop_evt = threading.Event()

    def _recv_n(conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            c = conn.recv(n - len(buf))
            if not c:
                raise EOFError
            buf.extend(c)
        return bytes(buf)

    def _serve(conn: socket.socket) -> None:
        conn.settimeout(3.0)
        try:
            raw = bytearray()
            while b"\r\n\r\n" not in raw:
                raw.extend(_recv_n(conn, 1))
            lines = raw.decode("latin-1").split("\r\n")
            hdrs: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, _, v = line.partition(":")
                    hdrs[k.strip().lower()] = v.strip()
            key = hdrs.get("sec-websocket-key", "")
            accept = base64.b64encode(
                hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("latin-1")
            conn.sendall(resp)

            # Read one client masked text frame, send PING then echo back
            b1, b2 = _recv_n(conn, 2)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", _recv_n(conn, 2))[0]
            mask = _recv_n(conn, 4) if (b2 & 0x80) else b""
            payload = _recv_n(conn, length)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            conn.sendall(_ws_encode_frame(0x9, b"hb", masked=False))
            echo = json.dumps({
                "echo": payload.decode("utf-8", errors="replace"),
                "origin": hdrs.get("origin"),
            }).encode("utf-8")
            conn.sendall(_ws_encode_frame(0x1, echo, masked=False))
            conn.sendall(_ws_encode_frame(0x8, b"", masked=False))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _loop() -> None:
        listen.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = listen.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=_serve, args=(conn,), daemon=True).start()

    threading.Thread(target=_loop, daemon=True).start()
    return listen, port, stop_evt


class _FakeBrowserBackend:
    """Deterministic in-memory browser backend for testing observe_browser."""

    def start(self, scope: Any, identify: Any, workspace: Any) -> None:
        self.url = "about:blank"

    def new_page(self, worker_key: str = "") -> dict[str, Any]:
        return {"url": "about:blank", "title": "Lab Page", "text": "Account #101", "worker": worker_key}

    def page_alive(self, page: Any) -> bool:
        return True

    def close_page(self, page: Any) -> None:
        pass

    def close(self) -> None:
        pass

    def goto(self, page: Any, url: str) -> dict[str, Any]:
        page["url"] = url
        return {"url": url, "status": 200, "title": "Lab Page"}

    def text(self, page: Any) -> str:
        return "Account #101 rendered DOM"


@pytest.fixture()
def http_lab():
    srv, port = _start_http_lab()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture()
def h2c_lab():
    sock, port, stop = _start_h2c_server()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        stop.set()
        sock.close()


@pytest.fixture()
def ws_lab():
    sock, port, stop = _start_ws_server()
    try:
        yield f"ws://127.0.0.1:{port}/ws", port
    finally:
        stop.set()
        sock.close()


def _mcp(server: HarnessMCPServer, name: str, arguments: dict[str, Any], rid: int = 1) -> dict[str, Any]:
    resp = server.handle({
        "jsonrpc": "2.0", "id": rid, "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None
    return resp["result"]["structuredContent"]


# ---------------------------------------------------------------------------
# 1. Traffic Ingest + Persistent Sessions + Replay Matrix
# ---------------------------------------------------------------------------

def test_traffic_importers_and_persistent_session_store(tmp_path):
    har = {
        "log": {
            "entries": [{
                "request": {
                    "method": "GET",
                    "url": "https://app.test/api/orders/ord_abc123?user=550e8400-e29b-41d4-a716-446655440000",
                    "headers": [{"name": "Authorization", "value": "Bearer tok"}],
                },
                "response": {"status": 200, "content": {"text": '{"id": 42}'}},
            }]
        }
    }
    har_reqs = import_har(har)
    assert len(har_reqs) == 1
    assert har_reqs[0].source == "har"

    raw_burp_req = base64.b64encode(
        b"POST /api/items/99 HTTP/1.1\r\nHost: app.test\r\nX-Test: 1\r\n\r\n{\"a\":1}"
    ).decode()
    burp_xml = (
        f'<items><item><url>https://app.test/api/items/99</url>'
        f'<method>POST</method><status>201</status>'
        f'<request base64="true">{raw_burp_req}</request></item></items>'
    )
    burp_reqs = import_burp_xml(burp_xml)
    assert len(burp_reqs) == 1
    assert burp_reqs[0].method == "POST"
    assert burp_reqs[0].body == '{"a":1}'

    # XXE DTD blocked
    with pytest.raises(TrafficReplayError, match="DTD/ENTITY"):
        import_burp_xml('<!DOCTYPE foo [<!ENTITY xxe "bad">]><items/>')

    curl_req = import_curl(
        'curl -X PATCH -H "Authorization: Bearer abc" -H "Content-Type: application/json" '
        '-d \'{"role":"admin"}\' https://app.test/api/users/77'
    )
    assert curl_req.method == "PATCH"
    assert curl_req.headers["Authorization"] == "Bearer abc"
    assert curl_req.body == '{"role":"admin"}'

    ids = harvest_object_ids(har_reqs + burp_reqs + [curl_req])
    assert "ord_abc123" in ids["prefixed_ids"]
    assert "550e8400-e29b-41d4-a716-446655440000" in ids["uuids"]
    assert "99" in ids["path_numeric_ids"]

    # Playwright storageState + PersistentSessionStore 0600
    ss = {
        "cookies": [{"name": "sid", "value": "cookie-secret", "domain": "127.0.0.1", "path": "/"}],
        "origins": [{
            "origin": "https://app.test",
            "localStorage": [{"name": "access_token", "value": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}],
        }],
    }
    imported = import_storage_state(ss, label="alice")
    assert imported["headers"]["Authorization"].startswith("Bearer eyJ")

    pfile = tmp_path / "sessions.json"
    pstore = PersistentSessionStore(pfile)
    desc = pstore.save_profile("alice", headers=imported["headers"], cookies=imported["cookies"])
    assert (pfile.stat().st_mode & 0o077) == 0
    assert desc["headers"]["Authorization"] == "[REDACTED]"
    assert desc["cookie_names"] == ["sid"]


def test_replay_matrix_filters_noise_and_catches_bola_and_method_override(http_lab, tmp_path, capsys):
    base_url, port = http_lab
    scope = [f"http://127.0.0.1:{port}"]
    reqs = [
        {"label": "idor", "method": "GET", "url": f"{base_url}/api/orders/ord_abc123"},
        {"label": "soft", "method": "GET", "url": f"{base_url}/api/soft-protected"},
        {"label": "spa", "method": "GET", "url": f"{base_url}/api/spa-fallback"},
        {"label": "admin", "method": "GET", "url": f"{base_url}/api/admin/settings"},
    ]
    actors = {
        "alice": {"headers": {"Authorization": "Bearer alice"}},
        "bob": {"headers": {"Authorization": "Bearer bob"}},
    }
    report = run_replay_matrix(
        requests=reqs,
        actors=actors,
        baseline_actor="alice",
        method_overrides=["PUT"],
        run_scope=scope,
        network_guard=NetworkGuard(allow_private=True),
    )
    cand_labels = {(c["request_label"], c["classification"]) for c in report["candidates"]}
    assert ("idor", "identical_normalized") in cand_labels
    assert ("admin", "method_override_2xx") in cand_labels
    # Soft-200 error & SPA fallback must NOT appear in candidates
    assert all(c["request_label"] not in {"soft", "spa"} for c in report["candidates"])

    # CLI test
    actors_path = tmp_path / "actors.json"
    actors_path.write_text(json.dumps(actors), encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args([
        "replay-matrix",
        "--curl", f'curl -H "Authorization: Bearer alice" {base_url}/api/orders/ord_abc123',
        "--actors-json", str(actors_path),
        "--allow-private",
        "--json",
    ])
    cmd_replay_matrix(args)
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["candidate_count"] == 1


# ---------------------------------------------------------------------------
# 2. Deterministic Auth Protocol Verifier
# ---------------------------------------------------------------------------

def test_auth_verifier_jwt_oauth_cookies_csrf_cors(http_lab, capsys):
    base_url, port = http_lab

    def _b64(obj: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    bad_jwt = f"{_b64({'alg': 'none', 'jku': 'https://evil.invalid/jwks.json', 'kid': '../../key'})}.{_b64({'sub': '1', 'password': 'secret'})}."
    jwt_res = inspect_jwt(bad_jwt)
    checks = {f["check"] for f in jwt_res["findings"]}
    assert {"jwt_alg_none", "jwt_empty_signature", "jwt_header_jku", "jwt_kid_unusual_chars", "jwt_missing_exp", "jwt_sensitive_claims"} <= checks
    assert jwt_res["claims"]["password"] == "[REDACTED]"

    oauth_res = audit_oauth_authorize_url(
        "https://idp.example/authorize?client_id=c1&response_type=code%20token&scope=openid&redirect_uri=http://app.example/cb%23frag"
    )
    o_checks = {f["check"] for f in oauth_res["findings"]}
    assert {"oauth_implicit_token_flow", "oauth_missing_state", "oauth_missing_pkce", "oidc_missing_nonce", "oauth_redirect_http", "oauth_redirect_parser_anomaly"} <= o_checks

    c_findings = audit_cookies([
        "session_id=abc; Path=/",
        "__Host-sid=xyz; Path=/app; Domain=example.com; SameSite=None",
    ])
    c_checks = {f["check"] for f in c_findings}
    assert {"cookie_missing_httponly", "cookie_missing_secure", "cookie_samesite_none_without_secure", "cookie_host_prefix_violation"} <= c_checks

    csrf_res = check_csrf_tokens("12345", "12345")
    assert {f["check"] for f in csrf_res["findings"]} == {"csrf_low_entropy", "csrf_shared_across_sessions"}

    cors_res = audit_cors_endpoint(
        url=f"{base_url}/api/cors-open",
        run_scope=[f"http://127.0.0.1:{port}"],
        network_guard=NetworkGuard(allow_private=True),
    )
    assert any(f["check"] == "cors_origin_reflection_with_credentials" for f in cors_res["findings"])
    assert any(f["check"] == "cors_missing_vary_origin" for f in cors_res["findings"])

    # CLI auth-audit
    parser = build_parser()
    args = parser.parse_args(["auth-audit", "--jwt", bad_jwt, "--csrf-a", "short", "--json"])
    cmd_auth_audit(args)
    out = json.loads(capsys.readouterr().out)
    assert out["jwt"]["finding_count"] >= 5
    assert out["csrf"]["finding_count"] == 1


# ---------------------------------------------------------------------------
# 3. HTTP/2 Single-Packet Burst, RFC 6455 WebSocket, and Multipart Upload
# ---------------------------------------------------------------------------

def test_h2_single_packet_and_websocket_cli(h2c_lab, ws_lab, capsys):
    h2_url, _h2_port = h2c_lab
    h2_res = run_h2_single_packet_sync(
        url=f"{h2_url}/api/redeem",
        method="POST",
        json_body={"coupon": "RACE"},
        count=4,
        network_guard=NetworkGuard(allow_private=True),
    )
    assert h2_res["mode"] == "h2_single_packet"
    assert h2_res["h2_supported"] is True
    assert h2_res["success_2xx"] == 4
    assert h2_res["potential_concurrency_issue"] is True
    assert h2_res["single_packet_bytes"] > 0

    # CLI lasr race-check --h2
    parser = build_parser()
    args = parser.parse_args([
        "race-check", "--url", f"{h2_url}/api/redeem", "--h2", "--count", "3",
        "--allow-private", "--json",
    ])
    cmd_concurrency(args)
    cli_h2 = json.loads(capsys.readouterr().out)
    assert cli_h2["mode"] == "h2_single_packet"
    assert cli_h2["success_2xx"] == 3

    # RFC 6455 WebSocket direct + CLI
    ws_url, _ws_port = ws_lab
    ws_res = observe_websocket(
        url=ws_url,
        origin="https://evil.invalid",
        headers={"Authorization": "Bearer secret-ws-token"},
        send_messages=[{"action": "ping_me"}],
        max_receive=2,
        network_guard=NetworkGuard(allow_private=True),
    )
    assert ws_res["upgraded"] is True
    assert ws_res["accept_valid"] is True
    assert ws_res["request_headers"]["Authorization"] == "[REDACTED]"
    assert ws_res["received_count"] >= 1
    assert "ping_me" in ws_res["received_messages"][0]["preview"]

    ws_args = parser.parse_args([
        "ws-observe", "--url", ws_url, "--send", "hello-ws", "--allow-private", "--json",
    ])
    cmd_ws_observe(ws_args)
    ws_cli = json.loads(capsys.readouterr().out)
    assert ws_cli["upgraded"] is True


# ---------------------------------------------------------------------------
# 4. Full Harness MCP Integration (33 tools + PoC packager + OOB + Browser)
# ---------------------------------------------------------------------------

def test_harness_mcp_phase5_end_to_end(http_lab, h2c_lab, ws_lab, tmp_path, capsys):
    base_url, http_port = http_lab
    h2_url, h2_port = h2c_lab
    ws_url, ws_port = ws_lab

    db = tmp_path / "phase5.db"
    store = EventStore(str(db))
    try:
        adapter = HarnessAdapter(
            store,
            browser_backend_factory=lambda: _FakeBrowserBackend(),
        )
        server = HarnessMCPServer(adapter, coordinator_token="coord-p5")
        assert len(TOOLS) == 50

        scope = [
            f"http://127.0.0.1:{http_port}",
            f"http://127.0.0.1:{h2_port}",
            f"http://127.0.0.1:{ws_port}",
        ]
        assert _mcp(server, "create_run", {
            "run_id": "p5-run", "target": base_url, "scope": scope,
            "coordinator_token": "coord-p5",
        })["ok"] is True

        assert _mcp(server, "add_intent", {
            "coordinator_token": "coord-p5",
            "packet": {
                "schema_version": "0.1.0",
                "run_id": "p5-run", "intent_id": "int-p5",
                "idempotency_key": "add-int-p5-key",
                "target": base_url, "scope": scope,
                "objective": "Full Phase 5 verification across all engines",
                "constraints": ["local loopback lab"],
                "budget": {"minutes": 10, "tool_calls": 60, "tokens": None},
                "evidence_required": ["response", "negative_control"],
                "lease_seconds": 120,
            },
        })["ok"] is True

        claim = _mcp(server, "claim", {
            "run_id": "p5-run", "intent_id": "int-p5",
            "worker_id": "w5", "idempotency_key": "claim-p5-key",
        })
        assert claim["ok"] is True
        tok = claim["claim_token"]

        # A. import_session (persistent cookie + header)
        imp = _mcp(server, "import_session", {
            "run_id": "p5-run",
            "session_id": "alice",
            "headers": {"Authorization": "Bearer alice"},
            "cookies": [{"name": "sid", "value": "alice-cookie", "domain": "127.0.0.1", "path": "/"}],
            "curl": f'curl -H "Authorization: Bearer alice" {base_url}/api/orders/ord_abc123',
        })
        assert imp["ok"] is True
        assert imp["session_profile"]["headers"]["Authorization"] == "[REDACTED]"
        assert "ord_abc123" in imp["harvested_ids"]["prefixed_ids"]

        # B. observe_http using persisted session_id + multipart upload
        obs_alice = _mcp(server, "observe_http", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok, "url": f"{base_url}/api/orders/ord_abc123",
            "session_id": "alice", "identity_label": "alice",
        })
        obs_bob = _mcp(server, "observe_http", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok, "url": f"{base_url}/api/orders/ord_abc123",
            "headers": {"Authorization": "Bearer bob"},
            "identity_label": "bob", "kind": "negative_control",
        })
        assert obs_alice["ok"] and obs_alice["http_status"] == 200
        assert obs_bob["ok"] and obs_bob["http_status"] == 200

        mp = _mcp(server, "observe_http", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok, "method": "POST", "url": f"{base_url}/api/upload",
            "multipart": {
                "fields": {"title": "doc1"},
                "files": [{"name": "file", "filename": "note.txt", "content_type": "text/plain", "content_text": "hello-multipart"}],
            },
        })
        assert mp["ok"] is True
        mp_body = json.loads(mp["observation"]["body"])
        assert mp_body == {"is_multipart": True, "has_filename": True, "has_field": True, "has_body": True}

        # C. replay_matrix via MCP
        rm = _mcp(server, "replay_matrix", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok,
            "requests": [{"label": "ord", "method": "GET", "url": f"{base_url}/api/orders/ord_abc123"}],
            "actors": {
                "alice": {"session_id": "alice"},
                "bob": {"headers": {"Authorization": "Bearer bob"}},
            },
            "baseline_actor": "alice",
        })
        assert rm["ok"] is True
        assert rm["candidate_count"] == 1
        assert rm["evidence_ref"].startswith("sha256:")

        # D. race_check with protocol="h2" via MCP
        h2 = _mcp(server, "race_check", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok, "url": f"{h2_url}/api/redeem",
            "protocol": "h2", "count": 3, "json_body": {"k": 1},
        })
        assert h2["ok"] is True
        assert h2["mode"] == "h2_single_packet"
        assert h2["success_2xx"] == 3

        # E. observe_websocket via MCP
        ws = _mcp(server, "observe_websocket", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok, "url": ws_url,
            "origin": "https://untrusted.invalid",
            "send_messages": ["hi-mcp-ws"],
        })
        assert ws["ok"] is True
        assert ws["upgraded"] is True
        assert ws["evidence_ref"].startswith("sha256:")

        # F. auth_audit live CORS via MCP
        aa = _mcp(server, "auth_audit", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok, "cors_url": f"{base_url}/api/cors-open",
        })
        assert aa["ok"] is True
        assert aa["cors"]["finding_count"] >= 2

        # G. oob_issue + oob_poll via MCP
        oob_tok = _mcp(server, "oob_issue", {
            "run_id": "p5-run", "label": "ssrf-check", "intent_id": "int-p5",
            "oob_base": "https://oob.operator.invalid",
        })
        assert oob_tok["ok"] is True
        assert oob_tok["token"].startswith("lasr-p5-run")

        oob_hit = _mcp(server, "oob_poll", {
            "run_id": "p5-run",
            "feed_text": f"GET /{oob_tok['token']} HTTP/1.1 from 203.0.113.10",
            "oob_base": "https://oob.operator.invalid",
        })
        assert oob_hit["ok"] is True
        assert oob_hit["count"] == 1
        assert oob_hit["new"] == 1

        # H. observe_browser via MCP + scope rejection
        br = _mcp(server, "observe_browser", {
            "run_id": "p5-run", "intent_id": "int-p5", "worker_id": "w5",
            "claim_token": tok, "action": "goto",
            "action_args": {"url": f"{base_url}/api/orders/ord_abc123"},
        })
        assert br["ok"] is True
        assert br["result"]["status"] == 200
        assert br["evidence_ref"].startswith("sha256:")

        with pytest.raises(HarnessScopeError):
            adapter.observe_browser(
                run_id="p5-run", intent_id="int-p5", worker_id="w5",
                claim_token=tok, action="goto",
                action_args={"url": "https://out-of-scope.invalid/"},
            )

        # I. submit_result -> record_finding -> export_poc (triager-ready PoC packager)
        sub = _mcp(server, "submit_result", {
            "worker_id": "w5", "claim_token": tok,
            "packet": {
                "schema_version": "0.1.0",
                "run_id": "p5-run", "intent_id": "int-p5",
                "idempotency_key": "res-p5-key",
                "status": "confirmed",
                "summary": "Bob can read Alice's private order record",
                "evidence_refs": [obs_alice["evidence_ref"]],
                "negative_control_ref": obs_bob["evidence_ref"],
                "coverage_delta": [{
                    "host": "127.0.0.1", "method": "GET",
                    "path": "/api/orders/ord_abc123",
                    "test_class": "access_control", "status": "tested",
                }],
                "blockers": [],
                "next_intent": None,
                "usage": {"tool_calls": 10, "minutes": 2.0, "tokens": None},
            },
        })
        assert sub["ok"] is True, sub

        rec = _mcp(server, "record_finding", {
            "coordinator_token": "coord-p5",
            "run_id": "p5-run", "intent_id": "int-p5",
            "idempotency_key": "find-p5-key",
            "finding": {
                "finding_id": "f-bola-1",
                "title": "Cross-user BOLA on /api/orders/{id}",
                "severity": "high",
                "description": "User bob retrieves user alice's order email and balance.",
                "verification_method": "dual-actor HTTP observation",
                "evidence_ref": obs_alice["evidence_ref"],
                "evidence_quote": "alice@corp.test",
                "negative_control_ref": obs_bob["evidence_ref"],
            },
        })
        assert rec["ok"] is True, rec

        poc = _mcp(server, "export_poc", {
            "run_id": "p5-run",
            "finding_id": "f-bola-1",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        })
        assert poc["ok"] is True
        assert poc["finding_count"] == 1
        pkg = poc["packages"][0]
        assert pkg["cvss"]["base_score"] == 6.5
        assert pkg["differential_summary"]["classification"] == "identical_normalized"
        assert pkg["differential_summary"]["distinct_auth_fingerprints"] is True
        assert len(pkg["curl_reproduction"]) == 2
        # Zero raw credentials leaked into generated curl or python PoC
        assert "Bearer alice" not in poc["markdown"]
        assert "Bearer bob" not in poc["markdown"]
        assert "$ALICE_AUTH_HEADER" in poc["markdown"]
        assert "$BOB_AUTH_HEADER" in poc["markdown"]
        # Generated Python PoC compiles cleanly
        compile(pkg["python_poc"], "<generated_poc>", "exec")

        # CLI poc-package writing to directory
        out_dir = tmp_path / "submission_out"
        parser = build_parser()
        p_args = parser.parse_args([
            "poc-package", "--db", str(db), "--run-id", "p5-run",
            "--out", str(out_dir), "--json",
        ])
        cmd_poc_package(p_args)
        cli_poc = json.loads(capsys.readouterr().out)
        assert cli_poc["finding_count"] == 1
        assert (out_dir / "SUBMISSION.md").is_file()
        assert (out_dir / "verify_f-bola-1.py").is_file()

        # Verify direct package_triager_submission call
        direct_pkg = package_triager_submission(store, "p5-run")
        assert direct_pkg["finding_count"] == 1
    finally:
        for bt in adapter._browser_tools.values():
            bt.close()
        store.close()


def test_cli_grouped_help_includes_phase5_commands():
    parser = build_parser()
    help_text = format_grouped_root_help(parser, color=False)
    for cmd in ("replay-matrix", "auth-audit", "ws-observe", "poc-package"):
        assert cmd in help_text
    assert "\nOther:\n" not in help_text
