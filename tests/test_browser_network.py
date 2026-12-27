"""Hermetic tests for the Camoufox/Playwright network recorder."""
from __future__ import annotations

import json
import sys
import types

from lasr.browser import BrowserTool, CamoufoxBackend
from lasr.store import EventStore
from lasr.tools import BROWSER_SCHEMA, HuntScope
from test_team import FakeBrowserBackend


class _FakePage:
    def __init__(self):
        self.handlers: dict[str, list] = {}
        self.url = "about:blank"

    def on(self, event, handler):
        self.handlers.setdefault(event, []).append(handler)

    def emit(self, event, payload):
        for handler in self.handlers.get(event, []):
            handler(payload)


class _FakeContext:
    def __init__(self):
        self.pages: list[_FakePage] = []

    def new_page(self):
        page = _FakePage()
        self.pages.append(page)
        return page


class _Request:
    def __init__(self, method="GET", url="http://127.0.0.1:9999/",
                 resource_type="document", headers=None, post_data=None):
        self.method = method
        self.url = url
        self.resource_type = resource_type
        self.headers = headers or {}
        self.post_data = post_data


class _Response:
    def __init__(self, request, status=200, headers=None):
        self.request = request
        self.url = request.url
        self.status = status
        self.headers = headers or {}


def test_camoufox_backend_attaches_request_response_listeners():
    backend = CamoufoxBackend()
    backend._context = _FakeContext()  # noqa: SLF001 - inject fake context
    page = backend.new_page("worker-1")
    assert "request" in page.handlers and "response" in page.handlers
    request = _Request(method="POST", url="http://127.0.0.1:9999/login",
                       resource_type="fetch",
                       headers={"Authorization": "Bearer secret-token",
                                "Accept": "application/json"},
                       post_data="user=alice")
    page.emit("request", request)
    page.emit("response", _Response(request, status=200,
                                    headers={"Set-Cookie": "sid=abc",
                                             "Content-Type": "application/json"}))
    records = backend.drain_network()
    assert len(records) == 2
    assert records[0]["kind"] == "request"
    assert records[0]["method"] == "POST"
    assert records[0]["url"].endswith("/login")
    assert records[0]["post_data"] == "user=alice"
    assert records[1]["kind"] == "response"
    assert records[1]["status"] == 200
    assert records[1]["request_method"] == "POST"
    assert backend.drain_network() == []


class _NetworkBackend(FakeBrowserBackend):
    def __init__(self, records):
        super().__init__()
        self.pending = list(records)

    def drain_network(self):
        records, self.pending = self.pending, []
        return records


def _tool(tmp_path, backend):
    store = EventStore(tmp_path / "lasr.db")
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    tool = BrowserTool(store=store, run_id="net", workspace=tmp_path / "ws",
                       scope=HuntScope.build("http://127.0.0.1:9999"),
                       identify=("X-Bug-Bounty", "Ini-Amin"),
                       backend=backend)
    return tool, store


def _install_fake_camoufox(monkeypatch, fake_cls):
    """Inject a fake camoufox.sync_api module so tests need no optional extra."""
    package = types.ModuleType("camoufox")
    sync_api = types.ModuleType("camoufox.sync_api")
    sync_api.Camoufox = fake_cls
    package.sync_api = sync_api
    monkeypatch.setitem(sys.modules, "camoufox", package)
    monkeypatch.setitem(sys.modules, "camoufox.sync_api", sync_api)
    return sync_api

def test_camoufox_backend_passes_configured_proxy_to_launch(tmp_path, monkeypatch):
    captured: list[dict] = []

    class _Ctx:
        def set_extra_http_headers(self, headers):
            self.headers = headers

        def route(self, pattern, handler):
            self.route_handler = handler

        def close(self):
            pass

    class _FakeCamoufox:
        def __init__(self, **kwargs):
            captured.append(kwargs)
            self.ctx = _Ctx()

        def __enter__(self):
            return self.ctx

        def __exit__(self, *args):
            return None

    _install_fake_camoufox(monkeypatch, _FakeCamoufox)
    scope = HuntScope.build("https://example.test")

    proxied = CamoufoxBackend(proxy_url="http://127.0.0.1:43210")
    proxied.start(scope, ("X-Bug-Bounty", "Ini-Amin"), tmp_path / "ws1")
    proxied.close()

    direct = CamoufoxBackend()
    direct.start(scope, ("X-Bug-Bounty", "Ini-Amin"), tmp_path / "ws2")
    direct.close()

    assert captured[0]["proxy"] == {"server": "http://127.0.0.1:43210"}
    assert "proxy" not in captured[1]

def test_browser_tool_proxy_url_reaches_default_backend_factory(tmp_path, monkeypatch):
    import lasr.browser as browser_module

    seen: list[str | None] = []

    class _RecordingBackend:
        def __init__(self, **kwargs):
            seen.append(kwargs.get("proxy_url"))

    monkeypatch.setattr(browser_module, "CamoufoxBackend", _RecordingBackend)
    tool = BrowserTool(store=None, run_id="r", workspace=tmp_path / "ws",
                       scope=HuntScope.build("https://example.test"),
                       proxy_url="http://127.0.0.1:9999")
    backend = tool._factory()  # noqa: SLF001 - factory wiring check
    assert seen == ["http://127.0.0.1:9999"]
    assert isinstance(backend, _RecordingBackend)

def test_team_record_proxy_wires_browser_proxy_url(tmp_path):
    from lasr.engine import HuntConfig
    from lasr.llm import ScriptedProvider, text_response
    from lasr.store import EventStore
    from lasr.team import TeamEngine

    store = EventStore(tmp_path / "lasr.db")
    planner = ScriptedProvider([text_response("done")], model="m")
    worker = ScriptedProvider([text_response("done")], model="m")
    config = HuntConfig(goal="proxy browser", target="http://127.0.0.1:9",
                        workspace=tmp_path / "ws", mode="team",
                        record_proxy=True, reviewer_enabled=False)
    engine = TeamEngine(planner, worker, store, config)
    try:
        assert engine.proxy is not None
        assert engine.browser.proxy_url == engine.proxy.url
    finally:
        engine.proxy.close()
        store.close()

def test_camoufox_backend_route_guard_blocks_private_resolution(tmp_path, monkeypatch):
    from lasr.network_guard import NetworkGuard

    handlers: list = []

    class _Ctx:
        def set_extra_http_headers(self, headers):
            pass

        def route(self, pattern, handler):
            handlers.append(handler)

        def close(self):
            pass

    class _FakeCamoufox:
        def __init__(self, **kwargs):
            self.ctx = _Ctx()

        def __enter__(self):
            return self.ctx

        def __exit__(self, *args):
            return None

    class _Reply:
        is_navigation_request = staticmethod(lambda: True)
        frame = type("Frame", (), {"parent_frame": None})()
        url = "https://allowed.example/secret"

    class _Route:
        def __init__(self):
            self.request = _Reply()
            self.aborted = False
            self.continued = False

        def abort(self):
            self.aborted = True

        def continue_(self):
            self.continued = True

    _install_fake_camoufox(monkeypatch, _FakeCamoufox)
    backend = CamoufoxBackend(
        network_guard=NetworkGuard(
            resolver=lambda _h, _p: ["10.0.0.5"]))
    backend.start(HuntScope.build("https://allowed.example"),
                  ("X-Bug-Bounty", "Ini-Amin"), tmp_path / "ws")
    try:
        route = _Route()
        handlers[0](route)
        assert route.aborted and not route.continued
    finally:
        backend.close()

def test_browser_tool_records_bounded_redacted_network_evidence(tmp_path, monkeypatch):
    monkeypatch.setenv("LASR_TEST_API_TOKEN", "supersecretvalue")
    records = []
    for i in range(250):
        records.append({
            "kind": "request", "method": "GET",
            "url": f"http://127.0.0.1:9999/item/{i}?token=supersecretvalue",
            "resource_type": "xhr",
            "headers": {"Authorization": "Bearer supersecretvalue",
                        "Accept": "application/json"},
            "post_data": "x" * 5000,
        })
    backend = _NetworkBackend(records)
    tool, store = _tool(tmp_path, backend)
    result = tool.execute({"action": "goto",
                           "url": "http://127.0.0.1:9999/"},
                          {"role": "worker", "intent_id": "i1"})
    assert result["status"] == 200
    assert result["network"]["count"] == 200
    digest = result["network"]["evidence_sha256"]
    blob = store.get_evidence(digest)
    assert blob is not None
    stored = json.loads(blob)
    assert len(stored) == 200
    assert "supersecretvalue" not in blob.decode()
    assert stored[0]["headers"]["Authorization"] == "[REDACTED]"
    assert stored[0]["headers"]["Accept"] == "application/json"
    assert len(stored[0]["url"]) <= 2000
    assert len(stored[0]["post_data"]) <= 2000
    events = [e for e in store.list_events(limit=200)
              if e.event_type == "browser.network"]
    assert events and events[-1].payload["count"] == 200
    assert events[-1].payload["evidence_sha256"] == digest
    assert "supersecretvalue" not in json.dumps(events[-1].payload)

    listing = tool.execute({"action": "network", "limit": 5},
                           {"role": "worker", "intent_id": "i1"})
    assert listing["count"] == 5 and listing["total"] == 200
    assert "network" in BROWSER_SCHEMA["function"]["parameters"]["properties"]["action"]["enum"]
    tool.close()
    store.close()


def test_browser_tool_without_recorder_keeps_old_results(tmp_path):
    backend = FakeBrowserBackend()
    tool, store = _tool(tmp_path, backend)
    result = tool.execute({"action": "goto",
                           "url": "http://127.0.0.1:9999/"})
    assert result["status"] == 200
    assert "network" not in result
    tool.close()
    store.close()


def test_pinning_proxy_rewrites_absolute_form_to_origin_form():
    """Express serve-static broke on absolute-form targets forwarded
    verbatim by the pinning proxy (SPA assets fell back to index.html).
    The proxy must rewrite the request line to origin-form."""
    import socket
    import threading

    from lasr.browser import _PinningProxy

    captured: list[bytes] = []
    upstream = socket.socket()
    upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(1)
    upstream_port = upstream.getsockname()[1]

    def serve_once():
        conn, _addr = upstream.accept()
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        captured.append(data)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                     b"Connection: close\r\n\r\nok")
        conn.close()
        upstream.close()

    thread = threading.Thread(target=serve_once, daemon=True)
    thread.start()

    class Guard:
        def resolve_checked(self, host, port, scope=None):
            return True, "", ["127.0.0.1"]

    proxy = _PinningProxy(Guard(), scope=None).start()
    try:
        with socket.create_connection(("127.0.0.1", proxy.port),
                                      timeout=5) as client:
            client.sendall(
                f"GET http://127.0.0.1:{upstream_port}/main.js?v=1 "
                "HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                "Connection: close\r\n\r\n".encode())
            response = client.recv(4096)
        assert b"200 OK" in response
    finally:
        proxy.close()
    thread.join(timeout=5)
    assert captured
    request_line = captured[0].split(b"\r\n", 1)[0]
    assert request_line == b"GET /main.js?v=1 HTTP/1.1"
    assert b"Connection: close" in captured[0]


def test_camoufox_profile_session_files_hardened_to_0600(tmp_path):
    import os
    from lasr.browser import CamoufoxBackend

    profile = tmp_path / "profile"
    profile.mkdir()
    cookies = profile / "cookies.sqlite"
    places = profile / "places.sqlite"
    cookies.write_text("session")
    places.write_text("history")
    os.chmod(cookies, 0o644)
    os.chmod(places, 0o644)
    try:
        CamoufoxBackend._active_profile = profile
        CamoufoxBackend._harden_profile_files()
        assert (cookies.stat().st_mode & 0o777) == 0o600
        assert (places.stat().st_mode & 0o777) == 0o600
    finally:
        CamoufoxBackend._active_profile = None
