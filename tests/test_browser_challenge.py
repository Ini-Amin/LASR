"""Tests for browser challenge handoff and cookie synchronization."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.browser import BrowserTool, BrowserUnavailable
from lasr.identities import IdentityJar
from lasr.pacing import ProgramGuidelines
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.waf import WafResilience


class _ChallengeBackend:
    """Fake browser backend that gains cf_clearance after navigation."""

    def __init__(self, cookies=None):
        self.cookies_after_goto = cookies if cookies is not None else [{
            "name": "cf_clearance", "value": "browser-token",
            "domain": "127.0.0.1", "path": "/", "secure": False,
            "httpOnly": True,
        }]
        self.actions = []
        self._cookies = []

    def start(self, scope, identify, workspace=None):
        self.actions.append(("start", workspace))

    def new_page(self, worker_key):
        return {"url": "about:blank", "worker": worker_key, "closed": False}

    def close_page(self, page):
        page["closed"] = True

    def page_alive(self, page):
        return not page["closed"]

    def goto(self, page, url):
        self.actions.append(("goto", url))
        page["url"] = url
        self._cookies = [dict(item) for item in self.cookies_after_goto]
        return {"url": url, "title": "Just a moment", "status": 403}

    def current_url(self, page):
        return page["url"]

    def cookies(self, page=None):
        return [dict(item) for item in self._cookies]

    def add_cookies(self, cookies):
        self.actions.append(("add_cookies", len(cookies)))

    def close(self):
        self.actions.append(("close", None))


def _identities(tmp_path) -> IdentityJar:
    path = tmp_path / "identities.json"
    path.write_text(json.dumps({
        "identities": {
            "alice": {"headers": {"X-Role": "user"}},
        }
    }), encoding="utf-8")
    return IdentityJar.load(path, jar_path=tmp_path / "jars.json")


def _browser(tmp_path, store, backend, identities=None, waf=None) -> BrowserTool:
    workspace = tmp_path / "ws"
    workspace.mkdir(parents=True, exist_ok=True)
    return BrowserTool(
        store=store, run_id="challenge", workspace=workspace,
        scope=HuntScope.build("http://127.0.0.1:9999"),
        backend=backend, identities=identities, waf=waf)


def test_browser_solve_syncs_cookies_and_records_evidence(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    identities = _identities(tmp_path)
    waf = WafResilience(store=store, run_id="challenge")
    backend = _ChallengeBackend()
    browser = _browser(tmp_path, store, backend, identities, waf)
    result = browser.execute({
        "action": "solve", "url": "http://127.0.0.1:9999/protected",
        "identity": "alice", "wait_seconds": 0.2,
    }, {"role": "worker", "intent_id": "i1"})
    assert result["cleared"] is True, result
    assert result["vendor"] == "cloudflare"
    assert result["clearance_cookie_names"] == ["cf_clearance"]
    assert result["synced_identities"] == ["alice"]
    assert "cf_clearance" in identities.cookie_names("alice")
    clearance = waf.clearance_for("127.0.0.1")
    assert clearance is not None
    assert clearance["cookies"]["cf_clearance"] == "browser-token"
    events = [event.event_type for event in store.list_events(limit=200)]
    assert "browser.challenge_solved" in events
    assert "waf.clearance_cached" in events
    blob = store.get_evidence(result["evidence_sha256"])
    assert blob is not None
    evidence = json.loads(blob)
    assert evidence["cleared"] is True
    assert "browser-token" not in json.dumps(result)
    assert "browser-token" not in blob.decode("utf-8")
    browser.close()
    store.close()


def test_browser_solve_requires_available_backend(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    workspace = tmp_path / "ws"
    workspace.mkdir(parents=True, exist_ok=True)

    def factory():
        raise BrowserUnavailable("install the optional extra")

    browser = BrowserTool(
        store=store, run_id="challenge", workspace=workspace,
        scope=HuntScope.build("http://127.0.0.1:9999"),
        backend_factory=factory)
    result = browser.execute({
        "action": "solve", "url": "http://127.0.0.1:9999/protected",
    }, {"role": "worker"})
    assert result["error"] == "browser_unavailable"
    assert "install" in result["message"]
    browser.close()
    store.close()


class _ChallengeLab:
    def __init__(self, *, accept_cookie: bool = True):
        self.seen_cookies = []
        self.accept_cookie = accept_cookie
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                cookie = self.headers.get("Cookie", "")
                lab.seen_cookies.append(cookie)
                if lab.accept_cookie and "cf_clearance=browser-token" in cookie:
                    payload = b"protected content"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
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


def _tools_for_lab(tmp_path, lab, browser, identities):
    workspace = tmp_path / "ws"
    workspace.mkdir(parents=True, exist_ok=True)
    return ToolExecutor(
        store=EventStore(tmp_path / "lasr.db"), run_id="auto",
        workspace=workspace, scope=HuntScope.build(lab.base),
        browser=browser, identities=identities,
        pacing_guidelines=ProgramGuidelines(
            max_rps=100.0, burst=100, min_delay_ms=0.0,
            max_retries=0, pause_on_block=False, block_threshold=99))


def test_automatic_handoff_replays_once_and_succeeds(tmp_path):
    lab = _ChallengeLab()
    try:
        identities = _identities(tmp_path)
        backend = _ChallengeBackend()
        workspace = tmp_path / "ws"
        workspace.mkdir(parents=True, exist_ok=True)
        browser = BrowserTool(
            store=EventStore(tmp_path / "lasr.db"), run_id="auto",
            workspace=workspace, scope=HuntScope.build(lab.base),
            backend=backend, identities=identities)
        tools = _tools_for_lab(tmp_path, lab, browser, identities)
        block = [{"signal": "waf_blocking", "status": 403,
                  "vendor": "cloudflare", "confidence": "high"}]
        tools.waf.observe("127.0.0.1", 403, {}, block)
        tools.waf.observe("127.0.0.1", 403, {}, block)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/protected",
            "identity": "alice",
        }, {"role": "worker", "intent_id": "i1"})
        assert result["status"] == 200, result
        assert "cf_clearance=browser-token" in lab.seen_cookies[-1]
        assert result["_waf_handoff"]["cleared"] is True
        assert result["_waf"]["state"] == "cleared"
        events = [event.event_type
                  for event in tools.store.list_events(limit=300)]
        assert "browser.challenge_solved" in events
        browser.close()
        tools.store.close()
    finally:
        lab.close()


def test_automatic_handoff_stops_after_one_blocked_replay(tmp_path):
    lab = _ChallengeLab(accept_cookie=False)
    try:
        identities = _identities(tmp_path)
        backend = _ChallengeBackend()
        workspace = tmp_path / "ws"
        workspace.mkdir(parents=True, exist_ok=True)
        browser = BrowserTool(
            store=EventStore(tmp_path / "lasr.db"), run_id="auto2",
            workspace=workspace, scope=HuntScope.build(lab.base),
            backend=backend, identities=identities)
        tools = _tools_for_lab(tmp_path, lab, browser, identities)
        block = [{"signal": "waf_blocking", "status": 403,
                  "vendor": "cloudflare", "confidence": "high"}]
        tools.waf.observe("127.0.0.1", 403, {}, block)
        tools.waf.observe("127.0.0.1", 403, {}, block)
        result = tools.execute("http_request", {
            "method": "GET", "url": lab.base + "/protected",
        }, {"role": "worker", "intent_id": "i1"})
        assert result["status"] == 403
        assert result["_waf_handoff"]["replayed"] is True
        assert result["_waf_handoff"]["replay_status"] == 403
        gotos = [action for action in backend.actions
                 if action[0] == "goto"]
        assert len(gotos) == 1
        browser.close()
        tools.store.close()
    finally:
        lab.close()

class _ClickChallengeBackend(_ChallengeBackend):
    """Fake backend that only yields clearance after a challenge control click."""

    def __init__(self):
        super().__init__(cookies=[])
        self.eval_calls = []

    def goto(self, page, url):
        self.actions.append(("goto", url))
        page["url"] = url
        self._cookies = []
        return {"url": url, "title": "Just a moment...", "status": 403}

    def eval(self, page, js):
        self.eval_calls.append(js)
        self._cookies = [{
            "name": "cf_clearance", "value": "browser-token",
            "domain": "127.0.0.1", "path": "/", "secure": False,
            "httpOnly": True,
        }]
        return 'input[type="checkbox"]'

def test_browser_solve_clicks_challenge_control_then_waits_for_clearance(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    backend = _ClickChallengeBackend()
    browser = _browser(tmp_path, store, backend)
    result = browser.execute({
        "action": "solve", "url": "http://127.0.0.1:9999/protected",
        "wait_seconds": 1.5, "vendor": "cloudflare",
    }, {"role": "worker", "intent_id": "i1"})
    assert result["cleared"] is True, result
    assert result["clearance_cookie_names"] == ["cf_clearance"]
    assert backend.eval_calls, "solve should attempt a challenge-control click"
    assert result.get("challenge_clicks") == 1
    browser.close()
    store.close()
