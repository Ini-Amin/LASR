from __future__ import annotations

import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.harness import _normalize_scope_path, _parse_scope_entry
from lasr.harness_observation import (
    ObservationError,
    _lab_tls_context,
    perform_observation,
)
from lasr.network_guard import NetworkGuard


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        data = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):  # noqa: ANN001
        return


def test_lab_tls_rejects_outside_loopback(tmp_path):
    ca = tmp_path / "cert.pem"
    ca.write_text("not a certificate")
    with pytest.raises(ObservationError, match="restricted to HTTPS targets"):
        _lab_tls_context("https://example.test/", str(ca))
    with pytest.raises(ObservationError, match="restricted to HTTPS targets"):
        _lab_tls_context("http://localhost:8443", str(ca))


def test_lab_tls_trusts_pinned_self_signed_certificate_only(tmp_path):
    import ssl
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", "1", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, capture_output=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    scope = [f"https://localhost:{port}"]
    common = dict(
        method="GET", url=f"https://localhost:{port}/", headers={},
        timeout=5.0, max_bytes=65536, run_scope=scope, intent_scope=scope,
        parse_scope_entry=_parse_scope_entry,
        normalize_scope_path=_normalize_scope_path,
        network_guard=NetworkGuard(allow_private=True),
        retries=0,
    )
    try:
        with pytest.raises(ObservationError):
            perform_observation(**common)
        result = perform_observation(**common, lab_tls_ca_file=str(cert))
        assert result["status"] == 200
        assert result["body"] == "ok"
    finally:
        server.shutdown()
        server.server_close()
