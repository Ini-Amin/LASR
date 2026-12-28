"""Tests for xss_scan transport (--proxy, --tls-impersonate, --user-agent)
and session identity formats (Playwright storageState, PersistentSessionStore).
"""
from __future__ import annotations

import argparse
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

import lasr.xss_scan as xss_scan
from lasr.identities import IdentityJar
from lasr.network_guard import NetworkGuard
from lasr.tls_fingerprint import NetworkBlockedTransportError, TransportError
from lasr.tools_base import HuntScope
from lasr.traffic_replay import PersistentSessionStore
from lasr.xss_scan import (
    DEFAULT_USER_AGENT,
    BrowserConfirmer,
    FetchError,
    HttpFetcher,
    XssScanConfig,
    XssScanner,
    add_xss_scan_parser,
    cmd_xss_scan,
    parse_identity_spec,
)


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def test_http_fetcher_routes_through_http_proxy_and_custom_user_agent() -> None:
    target_hits: list[dict[str, str]] = []
    proxy_hits: list[str] = []

    class TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            target_hits.append({
                "path": self.path,
                "ua": self.headers.get("User-Agent", ""),
                "identify": self.headers.get("X-Bug-Bounty", ""),
                "via_proxy": self.headers.get("X-Test-Proxy", ""),
            })
            body = b"<html><body>proxied-ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    target_server, target_port = _start_server(TargetHandler)

    class ForwardProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            proxy_hits.append(self.path)
            parts = urlsplit(self.path)
            conn = http.client.HTTPConnection(
                parts.hostname or "127.0.0.1", parts.port or 80, timeout=5)
            fwd_headers = {
                k: v for k, v in self.headers.items()
                if k.lower() not in ("proxy-connection", "host")
            }
            fwd_headers["X-Test-Proxy"] = "yes"
            req_path = parts.path or "/"
            if parts.query:
                req_path += "?" + parts.query
            conn.request("GET", req_path, headers=fwd_headers)
            resp = conn.getresponse()
            payload = resp.read()
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() != "transfer-encoding":
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)
            conn.close()

    proxy_server, proxy_port = _start_server(ForwardProxyHandler)
    try:
        scope = HuntScope.build(scope=["127.0.0.1"])
        fetcher = HttpFetcher(
            scope=scope,
            identify=("X-Bug-Bounty", "researcher-1"),
            rate=0,
            network_guard=NetworkGuard(allow_private=True),
            proxy_url=f"http://127.0.0.1:{proxy_port}",
            user_agent="Mozilla/5.0 CustomBrowser/1.0",
        )
        res = fetcher.fetch(f"http://127.0.0.1:{target_port}/probe?q=1")
        assert res.status == 200
        assert "proxied-ok" in res.body
        assert len(proxy_hits) == 1
        assert proxy_hits[0] == f"http://127.0.0.1:{target_port}/probe?q=1"
        assert len(target_hits) == 1
        assert target_hits[0]["ua"] == "Mozilla/5.0 CustomBrowser/1.0"
        assert target_hits[0]["identify"] == "researcher-1"
        assert target_hits[0]["via_proxy"] == "yes"
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()
        target_server.shutdown()
        target_server.server_close()


def test_http_fetcher_default_user_agent_and_validation() -> None:
    seen_ua: list[str] = []

    class UaHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            seen_ua.append(self.headers.get("User-Agent", ""))
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<p>ok</p>")

    server, port = _start_server(UaHandler)
    try:
        scope = HuntScope.build(scope=["127.0.0.1"])
        fetcher = HttpFetcher(
            scope=scope, rate=0,
            network_guard=NetworkGuard(allow_private=True))
        res = fetcher.fetch(f"http://127.0.0.1:{port}/")
        assert res.status == 200
        assert seen_ua == [DEFAULT_USER_AGENT]
    finally:
        server.shutdown()
        server.server_close()

    with pytest.raises(ValueError, match="unsupported proxy scheme"):
        XssScanConfig(seeds=["https://example.com"], proxy_url="ftp://127.0.0.1:21")
    with pytest.raises(ValueError, match="hostname"):
        XssScanConfig(seeds=["https://example.com"], proxy_url="http://")
    with pytest.raises(ValueError, match="control characters"):
        XssScanConfig(
            seeds=["https://example.com"], user_agent="Bad\r\nX-Inject: 1")

    cfg_socks = XssScanConfig(seeds=["https://example.com"], proxy_url="tor")
    assert cfg_socks.proxy_url == "socks5h://127.0.0.1:9050"
    cfg_socks5 = XssScanConfig(
        seeds=["https://example.com"], proxy_url="socks5h://127.0.0.1:1080")
    assert cfg_socks5.proxy_url == "socks5h://127.0.0.1:1080"


def test_tls_impersonate_validation_fallback_and_delegation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="tls_impersonate"):
        XssScanConfig(
            seeds=["https://example.com"], tls_impersonate="bad!profile")

    # 1. Fallback to urllib when curl_cffi is unavailable
    monkeypatch.setattr(xss_scan, "tls_is_available", lambda: False)
    seen_ua: list[str] = []

    class FallbackHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:  # noqa: N802
            seen_ua.append(self.headers.get("User-Agent", ""))
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<p>fallback</p>")

    server, port = _start_server(FallbackHandler)
    try:
        scope = HuntScope.build(scope=["127.0.0.1"])
        fetcher = HttpFetcher(
            scope=scope, rate=0,
            network_guard=NetworkGuard(allow_private=True),
            tls_impersonate="chrome",
        )
        assert fetcher.tls_impersonate is None
        assert fetcher.tls_fallback == "curl_cffi_not_installed"
        res = fetcher.fetch(f"http://127.0.0.1:{port}/")
        assert res.body == "<p>fallback</p>"
        assert seen_ua == [DEFAULT_USER_AGENT]
    finally:
        server.shutdown()
        server.server_close()

    # 2. Delegation to send_curl_cffi when available
    monkeypatch.setattr(xss_scan, "tls_is_available", lambda: True)
    calls: list[dict[str, Any]] = []

    def fake_send_curl_cffi(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {
            "status": 200,
            "headers": {"Content-Type": "text/html; charset=utf-8",
                        "X-Backend": "cffi"},
            "url": kwargs["url"],
            "body": b"<div>cffi-ok</div>",
            "truncated": False,
            "blocked_redirect": None,
        }

    monkeypatch.setattr(xss_scan, "send_curl_cffi", fake_send_curl_cffi)
    scope = HuntScope.build(scope=["127.0.0.1"])
    guard = NetworkGuard(allow_private=True)
    ident_jar = IdentityJar({"A": parse_identity_spec("sid=abc", "A")})
    fetcher_auto_ua = HttpFetcher(
        scope=scope, rate=0, network_guard=guard,
        identities=ident_jar,
        proxy_url="socks5h://127.0.0.1:1080",
        tls_impersonate="chrome",
    )
    assert fetcher_auto_ua.tls_impersonate == "chrome"
    assert fetcher_auto_ua.tls_fallback is None
    res = fetcher_auto_ua.fetch("http://127.0.0.1:8080/page", identity="A")
    assert res.status == 200
    assert res.body == "<div>cffi-ok</div>"
    assert res.content_type == "text/html"
    assert res.headers["x-backend"] == "cffi"
    assert len(calls) == 1
    call = calls[0]
    assert call["profile"] == "chrome"
    assert call["follow_redirects"] is False
    assert call["proxy_url"] == "socks5h://127.0.0.1:1080"
    assert call["network_guard"] is guard
    assert call["scope"] is scope
    assert call["cookie_jar"] is ident_jar.jar_for("A")
    # Default LASR UA is omitted so curl_cffi emits matching Chrome UA.
    assert "User-Agent" not in call["headers"]

    # Explicit custom UA is preserved even with tls_impersonate.
    fetcher_custom_ua = HttpFetcher(
        scope=scope, rate=0, network_guard=guard,
        tls_impersonate="firefox",
        user_agent="Mozilla/5.0 Explicit/1.0",
    )
    fetcher_custom_ua.fetch("http://127.0.0.1:8080/page")
    assert calls[-1]["headers"]["User-Agent"] == "Mozilla/5.0 Explicit/1.0"

    # TransportError / NetworkBlockedTransportError surface as FetchError.
    def fail_transport(**kwargs: Any) -> dict[str, Any]:
        raise TransportError("tls handshake failed")

    monkeypatch.setattr(xss_scan, "send_curl_cffi", fail_transport)
    with pytest.raises(FetchError, match="tls handshake failed"):
        fetcher_custom_ua.fetch("http://127.0.0.1:8080/page")

    def fail_blocked(**kwargs: Any) -> dict[str, Any]:
        raise NetworkBlockedTransportError("private_ip", host="127.0.0.1")

    monkeypatch.setattr(xss_scan, "send_curl_cffi", fail_blocked)
    with pytest.raises(FetchError, match="private_ip"):
        fetcher_custom_ua.fetch("http://127.0.0.1:8080/page")


def test_browser_confirmer_and_scanner_forward_proxy_url(tmp_path: Path) -> None:
    scope = HuntScope.build(scope=["example.com"])
    confirmer = BrowserConfirmer(
        scope=scope,
        workspace=tmp_path / "ws1",
        proxy_url="http://127.0.0.1:8888",
    )
    assert confirmer._tool.proxy_url == "http://127.0.0.1:8888"
    confirmer._store.close()

    cfg = XssScanConfig(
        seeds=["https://example.com/"],
        out_dir=tmp_path / "ws2",
        proxy_url="socks5h://127.0.0.1:1080",
        user_agent="Mozilla/5.0 Scanner/1.0",
    )
    scanner = XssScanner(cfg)
    assert scanner.fetcher.proxy_url == "socks5h://127.0.0.1:1080"
    assert scanner.fetcher.user_agent == "Mozilla/5.0 Scanner/1.0"
    own = scanner._confirmer_or_none()
    assert isinstance(own, BrowserConfirmer)
    assert own._tool.proxy_url == "socks5h://127.0.0.1:1080"
    own._store.close()


def test_parse_identity_spec_storage_state_and_session_store(
    tmp_path: Path,
) -> None:
    # 1. Playwright storageState.json with cookies + localStorage JWT
    jwt_val = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig123"
    storage_file = tmp_path / "alice-storage.json"
    storage_file.write_text(json.dumps({
        "cookies": [
            {"name": "session_id", "value": "sess-alice-1",
             "domain": "app.example.com", "path": "/", "secure": True},
            {"name": "csrf", "value": "tok-1",
             "domain": "app.example.com", "path": "/"},
        ],
        "origins": [
            {
                "origin": "https://app.example.com",
                "localStorage": [
                    {"name": "access_token", "value": jwt_val},
                    {"name": "theme", "value": "dark"},
                ],
            }
        ],
    }), encoding="utf-8")

    ident = parse_identity_spec(str(storage_file), "A")
    assert ident.cookies == {"session_id": "sess-alice-1", "csrf": "tok-1"}
    assert ident.headers["Authorization"] == f"Bearer {jwt_val}"

    # Verify XssScanner seeds same-origin localStorage into browser confirmer
    # and does NOT leak it to a different origin.
    seeded: list[tuple[list[dict[str, Any]], str, dict[str, str]]] = []

    class FakeConfirmer:
        def __call__(self, url: str, nonce: str) -> dict[str, Any]:
            return {"executed": False}

        def set_identity(
            self, cookies: list[dict[str, Any]],
            origin_url: str, local_storage: dict[str, str],
        ) -> dict[str, Any]:
            seeded.append((cookies, origin_url, dict(local_storage)))
            return {"ok": True}

    scanner = XssScanner(
        XssScanConfig(
            seeds=["https://app.example.com/"],
            identity_a=str(storage_file),
            out_dir=tmp_path / "scan-out",
        ),
        confirmer=FakeConfirmer(),
    )
    scanner._browser_set_identity("A", "https://app.example.com/dashboard")
    assert len(seeded) == 1
    assert seeded[0][2] == {"access_token": jwt_val, "theme": "dark"}

    # Reset tracker and check cross-origin isolation.
    scanner._browser_identity = "unset"
    scanner._browser_set_identity("A", "https://other.example.com/page")
    assert len(seeded) == 2
    assert seeded[1][2] == {}

    # 2. LASR PersistentSessionStore (<sessions.json>:<actor>)
    store_path = tmp_path / "lasr.db.sessions.json"
    store = PersistentSessionStore(store_path)
    store.save_profile(
        "alice",
        headers={"Authorization": "Bearer alice-tok", "X-Tenant": "t1"},
        cookies=[{"name": "sid", "value": "a-sid", "domain": "app.example.com"}],
    )
    store.save_profile(
        "bob",
        headers={"Authorization": "Bearer bob-tok"},
        cookies=[{"name": "sid", "value": "b-sid", "domain": "app.example.com"}],
    )

    ident_a = parse_identity_spec(f"{store_path}:alice", "A")
    assert ident_a.headers == {"Authorization": "Bearer alice-tok", "X-Tenant": "t1"}
    assert ident_a.cookies == {"sid": "a-sid"}

    ident_b = parse_identity_spec(f"{store_path}:bob", "B")
    assert ident_b.headers == {"Authorization": "Bearer bob-tok"}
    assert ident_b.cookies == {"sid": "b-sid"}

    with pytest.raises(ValueError, match="unknown session profile"):
        parse_identity_spec(f"{store_path}:charlie", "A")

    with pytest.raises(ValueError, match="multiple profiles"):
        parse_identity_spec(str(store_path), "A")

    # Single-profile store works even without :actor suffix.
    single_path = tmp_path / "single.sessions.json"
    single_store = PersistentSessionStore(single_path)
    single_store.save_profile(
        "only_user",
        headers={"X-Api-Key": "k-123"},
        cookies=[{"name": "c1", "value": "v1", "domain": "app.example.com"}],
    )
    ident_only = parse_identity_spec(str(single_path), "A")
    assert ident_only.headers == {"X-Api-Key": "k-123"}
    assert ident_only.cookies == {"c1": "v1"}

    # 3. Legacy formats still work unchanged
    legacy_cookie = parse_identity_spec("a=1; b=2", "A")
    assert legacy_cookie.cookies == {"a": "1", "b": "2"}
    assert legacy_cookie.headers == {}

    legacy_hdr = parse_identity_spec(
        "Authorization: Bearer old\nCookie: sid=old1; pref=1", "A")
    assert legacy_hdr.headers == {"Authorization": "Bearer old"}
    assert legacy_hdr.cookies == {"sid": "old1", "pref": "1"}


def test_cli_flags_parsed_and_invalid_values_return_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    add_xss_scan_parser(sub)
    args = parser.parse_args([
        "xss", "https://example.com/",
        "--proxy", "http://127.0.0.1:8080",
        "--tls-impersonate", "chrome",
        "--user-agent", "Mozilla/5.0 CLI/1.0",
        "--out", str(tmp_path / "out"),
    ])
    assert args.proxy == "http://127.0.0.1:8080"
    assert args.tls_impersonate == "chrome"
    assert args.user_agent == "Mozilla/5.0 CLI/1.0"

    bad_args = parser.parse_args([
        "xss", "https://example.com/",
        "--proxy", "ftp://127.0.0.1:21",
        "--out", str(tmp_path / "out2"),
    ])
    assert cmd_xss_scan(bad_args) == 2
    assert "unsupported proxy scheme" in capsys.readouterr().err
