"""Tests for proxy pool selection, identity coherence, and HTTP integration."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.identities import Identity, IdentityJar, identity_fingerprint
from lasr.pacing import ProgramGuidelines
from lasr.proxy_pool import ProxyPool
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Clock:
    def __init__(self, start: float = 5000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_proxy_pool_sticky_region_cooldown_and_rotation():
    clock = _Clock()
    pool = ProxyPool.from_value([
        {"url": "http://us1.proxy.test:8080", "region": "us",
         "label": "us1"},
        {"url": "http://eu1.proxy.test:8080", "region": "eu",
         "label": "eu1"},
    ], cooldown_seconds=60.0, clock=clock)
    first = pool.select("alice", "Example.Test", region="eu")
    assert first is not None and first.url == "http://eu1.proxy.test:8080"
    again = pool.select("alice", "example.test", region="eu")
    assert again is not None and again.url == first.url
    bob = pool.select("bob", "example.test", region="us")
    assert bob is not None and bob.url == "http://us1.proxy.test:8080"
    carol = pool.select("carol", "example.test", region="us")
    assert carol is not None and carol.url == bob.url
    pool.report_failure(bob, reason="403")
    after_failure = pool.select("dave", "example.test", region="us")
    assert after_failure is not None
    assert after_failure.url == "http://eu1.proxy.test:8080"
    clock.advance(61.0)
    recovered = pool.select("erin", "example.test", region="us")
    assert recovered is not None
    assert recovered.url == "http://us1.proxy.test:8080"
    rotated = pool.rotate("alice", "example.test")
    assert rotated is not None
    assert rotated.url == "http://us1.proxy.test:8080"
    snapshot = pool.snapshot()
    assert snapshot["count"] == 2
    assert snapshot["healthy"] == 1
    sticky = snapshot["sticky"]
    assert sticky["alice|example.test"] == "http://us1.proxy.test:8080"


def test_proxy_pool_parses_string_env_and_file(tmp_path, monkeypatch):
    pool = ProxyPool.from_value(
        "us=http://a.proxy.test:1, http://b.proxy.test:2")
    assert [(item.url, item.region) for item in pool.endpoints] == [
        ("http://a.proxy.test:1", "us"),
        ("http://b.proxy.test:2", ""),
    ]
    monkeypatch.setenv("LASR_PROXY_POOL",
                       "eu=http://e.proxy.test:3")
    env_pool = ProxyPool.from_value(None)
    assert [item.url for item in env_pool.endpoints] == [
        "http://e.proxy.test:3"]
    config = tmp_path / "proxies.json"
    config.write_text(json.dumps({
        "us": [{"url": "http://u1.proxy.test:4", "label": "u1"}],
        "proxies": [{"url": "http://x.proxy.test:5", "region": "eu"}],
    }), encoding="utf-8")
    file_pool = ProxyPool.from_file(config)
    regions = {item.url: item.region for item in file_pool.endpoints}
    assert regions["http://u1.proxy.test:4"] == "us"
    assert regions["http://x.proxy.test:5"] == "eu"


def test_identity_fingerprint_fields_and_profile_defaults(tmp_path):
    path = tmp_path / "identities.json"
    path.write_text(json.dumps({"identities": {
        "alice": {
            "headers": {"X-Role": "user"},
            "fingerprint": {
                "tls_profile": "chrome",
                "viewport": {"width": 1280, "height": 720},
                "locale": "de-DE",
                "proxy_region": "us",
            },
        },
        "plain": {"headers": {}},
    }}), encoding="utf-8")
    jar = IdentityJar.load(path, jar_path=tmp_path / "jars.json")
    alice = jar.get("alice")
    assert alice is not None
    assert alice.tls_profile == "chrome"
    assert alice.viewport == "1280x720"
    assert alice.locale == "de-DE"
    assert alice.proxy_region == "us"
    fingerprint = identity_fingerprint(alice)
    assert fingerprint["applied"] is True
    assert fingerprint["tls_profile"] == "chrome"
    assert "Chrome/131" in fingerprint["user_agent"]
    assert fingerprint["accept_language"].startswith("en-US")
    assert fingerprint["timezone"] == "America/New_York"
    # Explicit operator fields win over profile defaults.
    assert fingerprint["viewport"] == "1280x720"
    assert fingerprint["locale"] == "de-DE"
    assert fingerprint["proxy_region"] == "us"
    plain = identity_fingerprint(jar.get("plain"))
    assert plain["applied"] is False
    assert plain["user_agent"] == ""
    explicit = identity_fingerprint(
        Identity(name="x", tls_profile="firefox",
                 user_agent="OperatorAgent/1.0"))
    assert explicit["user_agent"] == "OperatorAgent/1.0"
    assert "Firefox/133" in identity_fingerprint(
        Identity(name="y", tls_profile="firefox"))["user_agent"]


class _LabelProxy:
    """Minimal forward proxy returning a fixed label and recording headers."""

    def __init__(self, label: str, *, status: int = 200,
                 extra_headers: dict[str, str] | None = None):
        self.label = label
        self.status = status
        self.seen = []
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                proxy.seen.append({"path": self.path,
                                   "headers": dict(self.headers)})
                payload = (b"Attention Required! Cloudflare captcha"
                           if proxy.status == 403
                           else proxy.label.encode("utf-8"))
                self.send_response(proxy.status)
                if proxy.status == 403:
                    self.send_header("Content-Type", "text/html")
                    self.send_header("cf-mitigated", "challenge")
                else:
                    self.send_header("Content-Type", "text/plain")
                for key, value in (extra_headers or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _identity_config(tmp_path, *, tls_profile: str = "") -> IdentityJar:
    fingerprint = {
        "user_agent": "FingerprintAgent/1.0",
        "accept_language": "id-ID,id;q=0.9",
        "proxy_region": "us",
    }
    if tls_profile:
        fingerprint["tls_profile"] = tls_profile
    path = tmp_path / "identities.json"
    path.write_text(json.dumps({"identities": {
        "alice": {"headers": {"X-Role": "user"},
                  "fingerprint": fingerprint},
    }}), encoding="utf-8")
    return IdentityJar.load(path, jar_path=tmp_path / "jars.json")


def _tools(tmp_path, *, identities, pool, store=None):
    return ToolExecutor(
        store=store or EventStore(tmp_path / "lasr.db"), run_id="proxy",
        workspace=tmp_path / "ws",
        scope=HuntScope.build("http://127.0.0.1:8081/"),
        identities=identities, proxy_pool=pool,
        pacing_guidelines=ProgramGuidelines(
            max_rps=100.0, burst=100, min_delay_ms=0.0,
            max_retries=0, pause_on_block=False, block_threshold=99))


def test_http_uses_sticky_proxy_and_records_identity_fingerprint(tmp_path):
    proxy_us = _LabelProxy("via-us")
    proxy_eu = _LabelProxy("via-eu")
    try:
        identities = _identity_config(tmp_path)
        pool = ProxyPool.from_value([
            {"url": proxy_us.url, "region": "us", "label": "us"},
            {"url": proxy_eu.url, "region": "eu", "label": "eu"},
        ])
        tools = _tools(tmp_path, identities=identities, pool=pool)
        result = tools.execute("http_request", {
            "method": "GET", "url": "http://127.0.0.1:8081/api",
            "identity": "alice",
        }, {"role": "worker"})
        assert result["status"] == 200, result
        assert result["body"] == "via-us"
        assert result["_proxy"]["url"] == proxy_us.url
        assert result["_proxy"]["region"] == "us"
        assert result["_proxy"]["selected"] is True
        assert result["_identity_fingerprint"]["user_agent"] == (
            "FingerprintAgent/1.0")
        seen = proxy_us.seen[-1]["headers"]
        assert seen["User-Agent"] == "FingerprintAgent/1.0"
        assert seen["Accept-Language"] == "id-ID,id;q=0.9"
        assert seen["X-Role"] == "user"
        assert seen["X-Bug-Bounty"] == "Ini-Amin"
        rotated = pool.rotate("alice", "127.0.0.1")
        assert rotated is not None and rotated.url == proxy_eu.url
        second = tools.execute("http_request", {
            "method": "GET", "url": "http://127.0.0.1:8081/api",
            "identity": "alice",
        }, {"role": "worker"})
        assert second["body"] == "via-eu"
        assert second["_proxy"]["url"] == proxy_eu.url
        assert second["_proxy"]["region"] == "eu"
        # Same identity and host stays on the rotated sticky proxy.
        third = tools.execute("http_request", {
            "method": "GET", "url": "http://127.0.0.1:8081/other",
            "identity": "alice",
        }, {"role": "worker"})
        assert third["body"] == "via-eu"
        tools.store.close()
    finally:
        proxy_us.close()
        proxy_eu.close()


def test_http_without_pool_has_no_proxy_metadata(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            payload = b"direct"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        tools = ToolExecutor(
            store=EventStore(tmp_path / "lasr.db"), run_id="direct",
            workspace=tmp_path / "ws", scope=HuntScope.build(base),
            pacing_guidelines=ProgramGuidelines(
                max_rps=100.0, burst=100, min_delay_ms=0.0,
                max_retries=0, pause_on_block=False))
        result = tools.execute("http_request", {
            "method": "GET", "url": base + "/"},
            {"role": "worker"})
        assert result["status"] == 200
        assert "_proxy" not in result
        assert "_identity_fingerprint" not in result
        tools.store.close()
    finally:
        server.shutdown()
        server.server_close()


def test_waf_rotate_proxy_action_rotates_and_emits_event(tmp_path):
    proxy_us = _LabelProxy("us", status=403)
    proxy_eu = _LabelProxy("eu", status=403)
    try:
        identities = _identity_config(tmp_path)
        pool = ProxyPool.from_value([
            {"url": proxy_us.url, "region": "us", "label": "us"},
            {"url": proxy_eu.url, "region": "eu", "label": "eu"},
        ])
        store = EventStore(tmp_path / "lasr.db")
        tools = _tools(tmp_path, identities=identities, pool=pool, store=store)
        block = [{"signal": "waf_blocking", "status": 403,
                  "vendor": "cloudflare", "confidence": "high"}]
        for _ in range(6):
            tools.waf.observe("127.0.0.1", 403, {}, block)
        first = tools.execute("http_request", {
            "method": "GET", "url": "http://127.0.0.1:8081/api",
            "identity": "alice",
        }, {"role": "worker"})
        assert first["status"] == 403
        assert first["_waf"]["action"] == "rotate_proxy"
        assert first["_proxy"]["url"] == proxy_us.url
        assert first["_proxy"]["rotated_to"] == proxy_eu.url
        assert len(proxy_us.seen) == 1
        assert len(proxy_eu.seen) == 0
        second = tools.execute("http_request", {
            "method": "GET", "url": "http://127.0.0.1:8081/api",
            "identity": "alice",
        }, {"role": "worker"})
        assert second["_proxy"]["url"] == proxy_eu.url
        assert len(proxy_eu.seen) == 1
        events = [event.event_type for event in store.list_events(limit=300)]
        assert "proxy.rotated" in events
        tools.store.close()
    finally:
        proxy_us.close()
        proxy_eu.close()


def test_identity_tls_profile_is_coherent_and_reports_unavailable(tmp_path,
                                                                  monkeypatch):
    from lasr import tls_fingerprint

    identities = _identity_config(tmp_path, tls_profile="chrome")
    pool = ProxyPool.from_value([
        {"url": "http://us.proxy.test:8080", "region": "us"}])
    monkeypatch.setattr(tls_fingerprint, "is_available", lambda: False)
    tools = _tools(tmp_path, identities=identities, pool=pool)
    result = tools.execute("http_request", {
        "method": "GET", "url": "http://127.0.0.1:8081/api",
        "identity": "alice",
    }, {"role": "worker"})
    assert result["error"] == "tls_impersonation_unavailable"
    assert result["profile"] == "chrome"
    tools.store.close()
