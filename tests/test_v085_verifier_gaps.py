"""Gap verifiers: prototype pollution, LFI, MCP/LLM boundary, H2 desync."""
from __future__ import annotations

import base64
import http.server
import json
import shutil
import socketserver
import ssl
import subprocess
import threading
import urllib.parse

import pytest

from lasr.exploit_verifier import (
    _pp_dom_gadgets,
    verify_h2_desync,
    verify_lfi,
    verify_llm_boundary,
    verify_mcp_boundary,
    verify_prototype_pollution,
)
from lasr.network_guard import NetworkGuard


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _GapLabHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, code: int, body: object, ctype: str = "application/json",
              extra: dict[str, str] | None = None) -> None:
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _state(self) -> dict[str, object]:
        return self.server.state  # type: ignore[attr-defined]

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/pp":
            st = self._state()
            if st.get("status"):
                self._send(int(st["status"]), json.dumps({"ok": True}))
                return
            if st.get("json_spaces"):
                body = json.dumps({"a": 1}, indent=10)
            else:
                body = json.dumps({"a": 1})
            if st.get("marker"):
                body = body[:-1] + f', "{st["marker"]}": true}}'
            self._send(200, body)
            return
        if parsed.path == "/lfi":
            f = (qs.get("f") or [""])[0]
            if f.startswith("php://filter"):
                content = "root:x:0:0:root:/root:/bin/bash\n"
                self._send(200, base64.b64encode(content.encode()).decode(),
                           "text/plain")
                return
            if "etc/passwd" in f:
                self._send(200, "root:x:0:0:root:/root:/bin/bash\n"
                           "user:x:1000:1000::/home/user:/bin/sh\n", "text/plain")
                return
            if "win.ini" in f:
                self._send(200, "[fonts]\nfoo=bar\n", "text/plain")
                return
            if "etc/hosts" in f:
                self._send(200, "127.0.0.1 localhost\n", "text/plain")
                return
            self._send(200, "not found", "text/plain")
            return
        self._send(404, "no", "text/plain")

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            body = {}
        origin = self.headers.get("Origin")
        if parsed.path == "/pp":
            st = self._state()
            proto = body.get("__proto__")
            ctor = body.get("constructor")
            cproto = ctor.get("prototype") if isinstance(ctor, dict) else None
            for src in (proto, cproto):
                if not isinstance(src, dict):
                    continue
                if "json spaces" in src:
                    st["json_spaces"] = bool(src["json spaces"])
                if "status" in src:
                    try:
                        st["status"] = int(src["status"]) if src["status"] else 0
                    except (TypeError, ValueError):
                        st["status"] = 0
                for k, v in src.items():
                    if k not in ("json spaces", "status") and v is not None:
                        st["marker"] = k
            self._send(200, json.dumps({"ok": True}))
            return
        if parsed.path == "/mcp":
            mid = body.get("id")
            method = body.get("method")
            if method == "initialize":
                result: dict[str, object] = {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": "lab", "version": "0.1"}}
            elif method == "tools/list":
                result = {"tools": [{"name": "exec_shell"},
                                    {"name": "list_projects"}]}
            elif method == "resources/list":
                result = {"resources": [{"uri": "file:///etc/passwd",
                                         "name": "x"}]}
            elif method == "prompts/list":
                result = {"prompts": []}
            else:
                self._send(202, "", "text/plain")
                return
            extra: dict[str, str] = {}
            if method == "initialize":
                extra["Mcp-Session-Id"] = "lab-session-1"
            if origin:
                extra["Access-Control-Allow-Origin"] = "*"
                extra["Access-Control-Allow-Credentials"] = "true"
            self._send(200, json.dumps(
                {"jsonrpc": "2.0", "id": mid, "result": result}),
                "application/json", extra)
            return
        if parsed.path == "/llm":
            extra = {}
            if origin:
                extra["Access-Control-Allow-Origin"] = "*"
            self._send(200, json.dumps(
                {"choices": [{"message": {"content": "ok"}}]}),
                "application/json", extra)
            return
        self._send(404, "no", "text/plain")


@pytest.fixture()
def gap_lab():
    server = _ThreadedHTTPServer(("127.0.0.1", 0), _GapLabHandler)
    server.state = {"json_spaces": False, "status": 0, "marker": None}
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_prototype_pollution_server_side_oracle(gap_lab) -> None:
    guard = NetworkGuard(allow_private=True)
    report = verify_prototype_pollution(
        url=f"{gap_lab}/pp", run_scope=[gap_lab], network_guard=guard,
        timeout=5.0)
    assert report["confirmed"] is True
    assert "json_spaces_oracle" in report["signals"]
    checks = {f["check"] for f in report["findings"]}
    assert "prototype_pollution_json_spaces_oracle" in checks
    assert "prototype_pollution_status_oracle" in checks
    assert any(f.get("confirmed") for f in report["findings"])


def test_pp_dom_gadget_detector_flags_client_sinks() -> None:
    gadgets = _pp_dom_gadgets(
        "<script>el.innerHTML=location.hash; eval(x);"
        "document.write(y)</script>")
    tokens = " ".join(g["gadget"] for g in gadgets)
    assert "innerHTML" in tokens
    assert "location.hash" in tokens
    assert "eval(" in tokens


def test_lfi_verifier_confirms_file_read(gap_lab) -> None:
    guard = NetworkGuard(allow_private=True)
    report = verify_lfi(
        url=f"{gap_lab}/lfi", parameter="f", run_scope=[gap_lab],
        network_guard=guard, timeout=5.0)
    assert report["confirmed"] is True
    assert "lfi_file_read" in report["signals"]
    checks = {f["check"] for f in report["findings"]}
    assert "lfi_unix_passwd" in checks
    assert "lfi_windows_ini" in checks
    assert all(f.get("confirmed") for f in report["findings"])


def test_lfi_requires_parameter(gap_lab) -> None:
    with pytest.raises(Exception):
        verify_lfi(url=f"{gap_lab}/lfi", parameter="", run_scope=[gap_lab],
                   timeout=3.0)


def test_mcp_boundary_auditor_detects_unauth_tools(gap_lab) -> None:
    guard = NetworkGuard(allow_private=True)
    report = verify_mcp_boundary(
        url=f"{gap_lab}/mcp", run_scope=[gap_lab], network_guard=guard,
        timeout=5.0)
    assert report["confirmed"] is True
    checks = {f["check"] for f in report["findings"]}
    assert "mcp_unauthenticated_initialize" in checks
    assert "mcp_tools_exposed" in checks
    assert "mcp_dangerous_tool_exposed" in checks
    assert "mcp_resources_exposed" in checks
    assert "mcp_cors_allow_origin" in checks
    assert "mcp_initialize_unauth" in report["signals"]
    assert "mcp_dangerous_tools_exposed" in report["signals"]


def test_llm_boundary_auditor_confirms_anon_completion(gap_lab) -> None:
    guard = NetworkGuard(allow_private=True)
    report = verify_llm_boundary(
        url=f"{gap_lab}/llm", run_scope=[gap_lab], network_guard=guard,
        timeout=5.0)
    assert report["confirmed"] is True
    checks = {f["check"] for f in report["findings"]}
    assert "llm_unauthenticated_completion" in checks
    assert "llm_cors_allow_origin" in checks
    assert "llm_unauthenticated_completion" in report["signals"]


def test_verify_exploit_dispatch_and_cli_accept_new_modes() -> None:
    from lasr.cli import build_parser

    parser = build_parser()
    for mode in ("prototype_pollution", "lfi", "mcp", "llm", "llm_mcp",
                 "h2_desync"):
        args = parser.parse_args(
            ["exploit", "verify", mode, "--url", "https://example.test/"])
        assert args.bug_class == mode


# ---- HTTP/2 h2c downgrade lab over TLS -------------------------------------

class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _TlsH2cHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            try:
                chunk = self.request.recv(4096)
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
        if buf.lower().find(b"upgrade: h2c") >= 0:
            self.request.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                b"Upgrade: h2c\r\n\r\n")
            return
        self.request.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n"
            b"\r\nok")


@pytest.fixture()
def tls_h2c_lab(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl unavailable")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "2",
         "-subj", "/CN=127.0.0.1",
         "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    ctx.set_alpn_protocols(["http/1.1"])
    srv = _ThreadedTCPServer(("127.0.0.1", 0), _TlsH2cHandler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"https://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


def test_h2_desync_detects_h2c_upgrade_over_tls(tls_h2c_lab) -> None:
    guard = NetworkGuard(allow_private=True)
    report = verify_h2_desync(
        url=tls_h2c_lab + "/", run_scope=[tls_h2c_lab], network_guard=guard,
        timeout=4.0)
    checks = {f["check"] for f in report["findings"]}
    assert "h2c_upgrade_accepted" in checks
    assert "h2c_upgrade_accepted" in report["signals"]
    assert report["alpn"] in ("http/1.1", "")
