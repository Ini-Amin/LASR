"""Hermetic tests for optional curl_cffi TLS fingerprint impersonation."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr import tls_fingerprint
from lasr.identities import IdentityJar
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

requires_curl_cffi = pytest.mark.skipif(
    not tls_fingerprint.is_available(),
    reason="curl_cffi optional fingerprint extra is not installed")


class _Lab:
    def __init__(self):
        self.seen: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.seen.append({"path": self.path,
                                 "headers": dict(self.headers)})
                if self.path == "/login":
                    payload = b'{"ok": true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header(
                        "Set-Cookie",
                        "sid=session-tls-secret; Path=/; HttpOnly")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if self.path == "/out":
                    self.send_response(302)
                    self.send_header("Location", "http://evil.example.test/x")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/echo")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                payload = json.dumps({
                    "cookie": self.headers.get("Cookie", ""),
                    "xbb": self.headers.get("X-Bug-Bounty", ""),
                    "ua": self.headers.get("User-Agent", ""),
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _tools(tmp_path, target, jar=None):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="tls", workspace=tmp_path / "ws",
                         scope=HuntScope.build(target), identities=jar)
    return tools, store


@requires_curl_cffi
def test_tls_impersonate_uses_browser_profile_and_keeps_identify_header(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/echo",
            "tls_impersonate": "chrome"}, {"role": "worker"})
        assert result.get("error") is None, result
        assert result["status"] == 200
        info = result["tls_impersonation"]
        assert info["profile"] == "chrome"
        assert info["applied"] is True
        assert info["backend"] == "curl_cffi"
        seen = lab.seen[-1]["headers"]
        assert seen["X-Bug-Bounty"] == "Ini-Amin"
        lower = {str(key).lower(): value for key, value in seen.items()}
        assert lower["user-agent"].startswith("Mozilla/5.0")
        lower_names = set(lower)
        assert "sec-ch-ua" in lower_names
        store.close()
    finally:
        lab.close()


@requires_curl_cffi
def test_tls_impersonate_keeps_explicit_operator_user_agent(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/echo",
            "headers": {"User-Agent": "OperatorAgent/1.0"},
            "tls_impersonate": "firefox"}, {"role": "worker"})
        assert result.get("error") is None, result
        assert lab.seen[-1]["headers"]["User-Agent"] == "OperatorAgent/1.0"
        assert result["tls_impersonation"]["profile"] == "firefox"
        store.close()
    finally:
        lab.close()


def test_tls_impersonate_rejects_unknown_profile_at_gate(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/echo",
            "tls_impersonate": "chrome; rm -rf /"}, {"role": "worker"})
        assert result["error"] == "unsupported_tls_impersonate", result
        assert not lab.seen
        store.close()
    finally:
        lab.close()


def test_tls_impersonate_reports_unavailable_backend(tmp_path, monkeypatch):
    lab = _Lab()
    try:
        monkeypatch.setattr(tls_fingerprint, "is_available", lambda: False)
        tools, store = _tools(tmp_path, lab.base)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/echo",
            "tls_impersonate": "chrome"}, {"role": "worker"})
        assert result["error"] == "tls_impersonation_unavailable", result
        assert "curl_cffi" in result["message"]
        assert not lab.seen
        store.close()
    finally:
        lab.close()


@requires_curl_cffi
def test_tls_impersonate_session_cookie_jar_persists_and_follows_in_scope_redirect(tmp_path):
    lab = _Lab()
    try:
        identities_path = tmp_path / "identities.json"
        identities_path.write_text(json.dumps({"identities": {
            "alice": {"headers": {"Authorization": "Bearer alice-tls-token"}}}}),
            encoding="utf-8")
        jar = IdentityJar.load(identities_path, jar_path=tmp_path / "jars.json")
        tools, store = _tools(tmp_path, lab.base, jar)
        login = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/login", "identity": "alice",
            "tls_impersonate": "chrome"}, {"role": "worker"})
        assert login.get("status") == 200, login
        assert login["headers"]["Set-Cookie"] == "[REDACTED]"
        exchange = json.loads(
            store.get_evidence(login["exchange_evidence_sha256"]))
        assert "session-tls-secret" in exchange["raw_cookies"]["set-cookie"]
        who = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/echo", "identity": "alice",
            "tls_impersonate": "chrome"}, {"role": "worker"})
        assert "session-tls-secret" in lab.seen[-1]["headers"].get("Cookie", "")
        assert json.loads(who["body"])["xbb"] == "Ini-Amin"

        redirect = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/redirect",
            "tls_impersonate": "chrome"}, {"role": "worker"})
        assert redirect.get("status") == 200, redirect
        assert redirect["url"].endswith("/echo")
        store.close()
    finally:
        lab.close()


@requires_curl_cffi
def test_tls_impersonate_stops_out_of_scope_redirect(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/out",
            "follow_redirects": True, "tls_impersonate": "chrome"},
            {"role": "worker"})
        assert result.get("status") == 302, result
        assert result["url"] == lab.base + "/out"
        events = [e for e in store.list_events(limit=100)
                  if e.event_type == "hunt.scope_denied"]
        assert events and events[-1].payload["error"] == "out_of_scope_redirect"
        store.close()
    finally:
        lab.close()


@requires_curl_cffi
def test_codemode_http_request_passes_tls_impersonate(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        code = (
            "import json\n"
            "r = http_request('GET', %r, tls_impersonate='safari')\n"
            "result = {'status': r.get('status'), 'profile': "
            "(r.get('tls_impersonation') or {}).get('profile'), "
            "'ua': json.loads(r['body'])['ua'] if r.get('body') else ''}\n"
            % (lab.base + "/echo",)
        )
        out = tools.execute("execute_code", {"code": code}, {"role": "worker"})
        assert out.get("result", {}).get("status") == 200, out
        assert out["result"]["profile"] == "safari"
        assert out["result"]["ua"].startswith("Mozilla/5.0")
        store.close()
    finally:
        lab.close()


def test_pinned_curl_options_skip_ipv6_when_ipv4_present():
    from lasr.tls_fingerprint import _pinned_curl_options
    class _Opt:
        RESOLVE = "RESOLVE"
    mixed = ["172.67.223.128", "2606:4700:3035::ac43:df80", "104.21.62.116"]
    out = _pinned_curl_options("my.hivelocity.net", 443, mixed, _Opt.RESOLVE)
    assert out == {_Opt.RESOLVE: [
        "my.hivelocity.net:443:172.67.223.128",
        "my.hivelocity.net:443:104.21.62.116",
    ]}
    v6_only = _pinned_curl_options(
        "v6.example.test", 443, ["2606:4700:3035::ac43:df80"], _Opt.RESOLVE)
    assert v6_only == {_Opt.RESOLVE: [
        "v6.example.test:443:2606:4700:3035::ac43:df80"]}


def test_impersonate_for_user_agent_mapping():
    from lasr.tls_fingerprint import impersonate_for_user_agent
    assert impersonate_for_user_agent(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36") == "chrome"
    assert impersonate_for_user_agent(
        "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0") == "firefox"
    assert impersonate_for_user_agent(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.4 Safari/605.1.15") == "safari"
    assert impersonate_for_user_agent("SomeRandomBot/1.0") is None
    assert impersonate_for_user_agent("") is None
    assert impersonate_for_user_agent(None) is None


def test_browser_engine_tls_always_firefox_for_camoufox():
    from lasr.tls_fingerprint import browser_engine_tls
    assert browser_engine_tls(
        "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0"
    ) == ("firefox", False)
    assert browser_engine_tls(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ) == ("firefox", True)
    assert browser_engine_tls("") == ("firefox", False)


def test_transport_mismatch_warning(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from lasr.harness import _normalize_scope_path, _parse_scope_entry
    from lasr.harness_observation import perform_observation
    from lasr.network_guard import NetworkGuard

    class _H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_GET(self):
            payload = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        common = dict(timeout=10.0, max_bytes=65536, run_scope=[base],
                      intent_scope=[base], parse_scope_entry=_parse_scope_entry,
                      normalize_scope_path=_normalize_scope_path,
                      network_guard=NetworkGuard(allow_private=True))
        chrome_ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                     "AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
        bad = perform_observation(
            method="GET", url=base + "/x",
            headers={"User-Agent": chrome_ua}, tls_impersonate="firefox",
            **common)
        assert bad["status"] == 200
        assert "transport_mismatch_warning" in bad
        good = perform_observation(
            method="GET", url=base + "/x",
            headers={"User-Agent": chrome_ua}, tls_impersonate="chrome",
            **common)
        assert good["status"] == 200
        assert "transport_mismatch_warning" not in good
    finally:
        server.shutdown()
        server.server_close()


def test_chunked_body_uses_chunked_transfer_framing():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from lasr.harness import _normalize_scope_path, _parse_scope_entry
    from lasr.harness_observation import perform_observation
    from lasr.network_guard import NetworkGuard

    seen: dict = {}

    class _H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def do_POST(self):
            seen["te"] = self.headers.get("Transfer-Encoding")
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            payload = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        result = perform_observation(
            method="POST", url=base + "/echo", headers={},
            body="chunked-marker-body", chunked_body=True,
            timeout=10.0, max_bytes=65536, run_scope=[base],
            intent_scope=[base], parse_scope_entry=_parse_scope_entry,
            normalize_scope_path=_normalize_scope_path,
            network_guard=NetworkGuard(allow_private=True))
        assert result["status"] == 200
        assert result.get("chunked_body") is True
        assert (seen.get("te") or "").lower() == "chunked"
    finally:
        server.shutdown()
        server.server_close()
