"""v0.8.4: fix gaps 1-4 from the adversarial coverage map.

1. NET-1: BrowserTool navigation that REDIRECTS to a different literal host
   (out-of-scope) is denied, with a scope_denied event.
2. SEC-1 (tools_http/urllib layer): ToolExecutor http_request redirect to a
   different literal host never forwards Authorization.
3. GATE-12: nested headers holding operator env secrets are rejected
   (operator_secret_blocked), no top-level-only string check.
4. SCAN-2/3: HttpFetcher and GraphQL WebSocket client reject out-of-scope or
   private-network URLs up front, before any socket use.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from lasr import xss_scan
from lasr.browser import BrowserTool
from lasr.gate import ExecutionGate
from lasr.harness import HarnessAdapter
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.xss_graphql_ext import GraphQLSubscriptionClient, WebSocketError


# -- 1. BrowserTool redirect scope denial ------------------------------------


class _RedirectBackend:
    """Backend whose final URL (post-redirect) is a different literal host."""

    def start(self, scope: Any, identify: Any = None, workspace: Path | None = None) -> None:
        return None

    def new_page(self, worker_key: str = "w", actor: str = "default") -> dict[str, Any]:
        return {"url": "about:blank"}

    def page_alive(self, page: Any) -> bool:
        return True

    def close_page(self, page: Any) -> None:
        return None

    def goto(self, page: Any, url: str, **_kwargs: Any) -> dict[str, Any]:
        page["url"] = "http://localhost:9999/private"
        return {"url": "http://localhost:9999/private",
                "status": 200, "title": "private"}

    def close(self) -> None:
        return None


def test_browser_redirect_to_out_of_scope_is_denied(tmp_path: Path) -> None:
    # Reuse the public BrowserTool route; the final URL is re-checked after the
    # backend's redirect so an out-of-scope destination is not silently allowed.
    store = EventStore(tmp_path / "lasr.db")
    # Minimal backend interface (only what _goto touches).
    class Backend(_RedirectBackend):
        pass

    # Add required helpers that _goto/neighbors call through _call().
    class FullBackend(Backend):
        def current_url(self, page: Any) -> str:
            return page.get("url") or ""

        def cookies(self, page: Any = None, actor: str | None = None
                    ) -> list[dict[str, Any]]:
            return []

        def title(self, page: Any) -> str:
            return "private"

        def eval(self, page: Any, js: str) -> Any:
            return ""

        def drain_network(self, page: Any = None) -> list[dict[str, Any]]:
            return []

        def drain_page_events(self, page: Any = None) -> list[dict[str, Any]]:
            return []

    tool = BrowserTool(store=store, run_id="unit",
                       workspace=tmp_path / "ws",
                       scope=HuntScope.build("http://127.0.0.1:8000"),
                       backend_factory=lambda: FullBackend())
    try:
        res = tool.execute(
            {"action": "goto", "url": "http://127.0.0.1:8000/start"},
            {"role": "worker"})
        assert res.get("error") == "out_of_scope"
        assert res.get("denied") is True
        assert res.get("host") == "localhost"
        events = [e for e in store.list_events(limit=10)
                  if e.event_type == "hunt.scope_denied"]
        assert events, "scope denial was not recorded"
    finally:
        tool.close()
        store.close()


# -- 2. tools_http urllib cross-host redirect header leak ----------------------


class _RedirectLab:
    def __init__(self) -> None:
        self.seen_secret = False
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return None

            def do_GET(self) -> None:
                if self.path == "/start":
                    target = f"http://localhost:{self.server.server_address[1]}/private"
                    self.send_response(302)
                    self.send_header("Location", target)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/private":
                    lab.seen_secret = bool(self.headers.get("Authorization"))
                    body = b"private"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_RedirectLab":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


def _tools(store: EventStore, workspace: Path, base: str) -> ToolExecutor:
    return ToolExecutor(
        store=store, run_id="urllib-e2e", workspace=workspace,
        scope=HuntScope.build(base))


def test_tools_http_redirect_never_forwards_auth_to_outside_host(
    tmp_path: Path,
) -> None:
    with _RedirectLab() as lab:
        store = EventStore(tmp_path / "lasr.db")
        base = f"http://127.0.0.1:{lab.port}"
        tools = _tools(store, tmp_path / "ws", base)
        try:
            tools.execute("http_request", {
                "method": "GET", "url": f"{base}/start",
                "headers": {"Authorization": "Bearer MAGIC-SECRET-123"},
                "follow_redirects": True,
            }, {"role": "worker"})
            assert lab.seen_secret is False
        finally:
            store.close()


# -- 3. nested-secret guard (GATE-12) -----------------------------------------


def test_nested_headers_with_operator_secret_blocked(tmp_path: Path,
                                                     monkeypatch) -> None:
    secret_value = "nested-envsecret-987654321"
    monkeypatch.setenv("NESTED_INTENT_TEST_TOKEN", secret_value)
    store = EventStore(tmp_path / "lasr.db")
    gate = ExecutionGate(
        store=store, run_id="nested-test",
        scope=HuntScope.build("http://127.0.0.1:8000"),
        identify=("X-Bug-Bounty", "ini-amin"),
        workspace=tmp_path / "ws")
    decision = gate.check("http_request", {
        "method": "GET",
        "url": "http://127.0.0.1:8000/api",
        "headers": {"Authorization": f"Bearer {secret_value}"},
    }, {"role": "worker"})
    assert not decision.allowed
    assert decision.error == "operator_secret_blocked"


def test_nested_header_without_operator_secret_is_allowed(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    gate = ExecutionGate(
        store=store, run_id="nested-test-ok",
        scope=HuntScope.build("http://127.0.0.1:8000"),
        identify=("X-Bug-Bounty", "ini-amin"),
        workspace=tmp_path / "ws")
    decision = gate.check("http_request", {
        "method": "GET", "url": "http://127.0.0.1:8000/api",
        "headers": {"X-Custom": "fine"},
    }, {"role": "worker"})
    assert decision.allowed or decision.error != "operator_secret_blocked"


# -- 4. HttpFetcher and GraphQL WS scope guards (SCAN-2/3) ---------------------


def test_http_fetcher_rejects_out_of_scope_url_before_network() -> None:
    fetcher = xss_scan.HttpFetcher(scope=HuntScope.build(
        "http://allowed.example.test"))
    with pytest.raises(xss_scan.FetchError):
        fetcher.fetch("http://localhost:8000/private")


def test_graphql_ws_rejects_out_of_scope_url() -> None:
    with pytest.raises(WebSocketError, match="out_of_scope"):
        GraphQLSubscriptionClient(
            "ws://localhost:8000/graphql",
            scope=HuntScope.build("http://127.0.0.1:8000"))
