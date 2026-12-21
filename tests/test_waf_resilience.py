"""Tests for the per-host WAF resilience state machine."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.waf import (WafResilience, clearance_cookie_names,
                      ladder_for, parse_cookie_items)


class _Clock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _block(vendor: str = "cloudflare") -> list[dict]:
    return [{
        "signal": "waf_blocking", "status": 403, "vendor": vendor,
        "confidence": "high", "detail": "challenge",
        "evidence": ["header:cf-mitigated"],
    }]


def test_ladder_escalates_deterministically_per_host():
    clock = _Clock()
    waf = WafResilience(clock=clock)
    first = waf.observe("Example.Test", 403, {}, _block(), now=clock())
    assert first["blocked"] is True
    assert first["action"] == "reduce_rate"
    assert first["attempt"] == 1
    second = waf.observe("example.test", 403, {}, _block(), now=clock())
    assert second["action"] == "tls_impersonate"
    assert second["attempt"] == 2
    third = waf.observe("example.test", 403, {}, _block(), now=clock())
    assert third["action"] == "browser_handoff"
    assert third["should_handoff"] is True
    other = waf.observe("other.test", 403, {}, _block("aws"), now=clock())
    assert other["action"] == "reduce_rate"
    assert other["vendor"] == "aws"
    assert ladder_for("cloudflare")[0] == "detect"
    assert ladder_for("cloudflare")[-1] == "operator_review"


def test_clearance_cache_ttl_and_invalidation_events(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    clock = _Clock()
    waf = WafResilience(store=store, run_id="r1", clock=clock,
                        clearance_ttl_seconds=60.0)
    recorded = waf.record_clearance(
        "example.test",
        [{"name": "cf_clearance", "value": "secret-clearance"},
         {"name": "theme", "value": "dark"}],
        vendor="cloudflare", now=clock())
    assert recorded["recorded"] is True
    assert recorded["clearance_cookie_names"] == ["cf_clearance"]
    assert waf.cookie_header_for("example.test", now=clock()) == (
        "cf_clearance=secret-clearance")
    clearance = waf.clearance_for("example.test", now=clock())
    assert clearance is not None
    assert clearance["cookies"]["cf_clearance"] == "secret-clearance"
    clock.advance(61.0)
    assert waf.clearance_for("example.test", now=clock()) is None
    events = [e.event_type for e in store.list_events(limit=100)]
    assert "waf.clearance_cached" in events
    assert "waf.clearance_expired" in events
    waf.record_clearance("example.test", {"cf_clearance": "again"},
                         vendor="cloudflare", now=clock())
    assert waf.invalidate("example.test", reason="stale", now=clock()) is True
    assert waf.clearance_for("example.test", now=clock()) is None
    assert any(e.event_type == "waf.clearance_invalidated"
               for e in store.list_events(limit=100))
    store.close()


def test_parse_set_cookie_header_and_clearance_names():
    headers = {
        "Set-Cookie": "cf_clearance=abc; Path=/; Secure; HttpOnly; "
                      "Max-Age=1800, theme=dark; Path=/"}
    names = clearance_cookie_names(headers)
    assert names == ["cf_clearance"]
    items = parse_cookie_items(headers, vendor="cloudflare")
    assert items == [{"name": "cf_clearance", "value": "abc"}]
    assert parse_cookie_items("aws-waf-token=xyz; Path=/", vendor="aws") == [
        {"name": "aws-waf-token", "value": "xyz"}]


def test_observe_clears_block_on_success_and_caches_response_cookie():
    clock = _Clock()
    waf = WafResilience(clock=clock)
    waf.observe("example.test", 403, {}, _block(), now=clock())
    cleared = waf.observe(
        "example.test", 200,
        {"Set-Cookie": "cf_clearance=fresh; Path=/"},
        [], now=clock())
    assert cleared["state"] == "cleared"
    assert cleared["action"] == "cache_clearance"
    assert cleared["clearance_cookie_names"] == ["cf_clearance"]
    assert cleared["consecutive_blocks"] == 0
    plain = waf.observe("example.test", 200, {}, [], now=clock())
    assert plain["state"] == "cleared"
    assert plain["clearance_cached"] is True


class _WafLab:
    def __init__(self):
        self.seen_cookies: list[str] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                cookie = self.headers.get("Cookie", "")
                lab.seen_cookies.append(cookie)
                if "cf_clearance=good" in cookie:
                    payload = b"protected content"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    payload = b"Attention Required! Cloudflare captcha"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("cf-mitigated", "challenge")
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


def test_http_request_records_waf_decision_and_replays_cached_clearance(tmp_path):
    lab = _WafLab()
    store = EventStore(tmp_path / "lasr.db")
    try:
        tools = ToolExecutor(store=store, run_id="waf", workspace=tmp_path / "ws",
                             scope=HuntScope.build(lab.base))
        blocked = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/protected"}, {"role": "worker"})
        assert blocked["status"] == 403
        assert blocked["_waf"]["blocked"] is True
        assert blocked["_waf"]["vendor"] == "cloudflare"
        assert blocked["_waf"]["action"] == "reduce_rate"
        tools.waf.record_clearance(
            "127.0.0.1", [{"name": "cf_clearance", "value": "good"}],
            vendor="cloudflare")
        replay = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/protected"}, {"role": "worker"})
        assert replay["status"] == 200, replay
        assert replay["_waf"]["state"] == "cleared"
        assert "cf_clearance=good" in lab.seen_cookies[-1]
        events = [e.event_type for e in store.list_events(limit=200)]
        assert "waf.clearance_cached" in events
        assert any(e.event_type == "waf.host_state"
                   and e.payload.get("host") == "127.0.0.1"
                   and e.payload.get("state") == "blocked"
                   for e in store.list_events(limit=200))
    finally:
        store.close()
        lab.close()


def test_cached_clearance_does_not_override_explicit_cookie_header(tmp_path):
    lab = _WafLab()
    store = EventStore(tmp_path / "lasr.db")
    try:
        tools = ToolExecutor(store=store, run_id="waf2", workspace=tmp_path / "ws",
                             scope=HuntScope.build(lab.base))
        tools.waf.record_clearance(
            "127.0.0.1", [{"name": "cf_clearance", "value": "good"}],
            vendor="cloudflare")
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/protected",
            "headers": {"Cookie": "cf_clearance=bad"}}, {"role": "worker"})
        assert result["status"] == 403
        assert lab.seen_cookies[-1] == "cf_clearance=bad"
    finally:
        store.close()
        lab.close()
