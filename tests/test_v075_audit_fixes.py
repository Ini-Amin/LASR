"""Regression tests for v0.7.5 audit hardening and stability fixes."""
from __future__ import annotations

import http.cookiejar
import os
import shutil
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from lasr.browser import CamoufoxBackend
from lasr.harness import HarnessAdapter, _normalize_scope_path, _parse_scope_entry
from lasr.harness_mcp import HarnessMCPServer
from lasr.harness_observation import perform_observation
from lasr.leases import MutationLeaseManager
from lasr.network_guard import NetworkGuard
from lasr.proxy import RecordingProxy
from lasr.store import EventStore
from lasr.tools import HuntScope
from lasr.tools_shell import _shell_command_needs_net


def _make_adapter(tmp_path: Path) -> tuple[EventStore, HarnessAdapter]:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(
        run_id="run-1",
        target="https://lab.invalid",
        scope=["https://lab.invalid"],
    )
    adapter.add_intent({
        "schema_version": "0.1.0",
        "run_id": "run-1",
        "intent_id": "intent-1",
        "idempotency_key": "task-v075-1",
        "target": "https://lab.invalid",
        "scope": ["https://lab.invalid"],
        "objective": "audit regression checks",
        "constraints": [],
        "budget": {"tool_calls": 20, "minutes": 10, "tokens": 50000},
        "evidence_required": ["response"],
        "lease_seconds": 60,
    })
    return store, adapter


def test_bound_worker_cannot_autofill_coordinator_token(tmp_path: Path) -> None:
    store, adapter = _make_adapter(tmp_path)
    try:
        packet = {
            "schema_version": "0.1.0",
            "run_id": "run-1",
            "intent_id": "intent-2",
            "idempotency_key": "task-v075-2",
            "target": "https://lab.invalid",
            "scope": ["https://lab.invalid"],
            "objective": "should require token for worker",
            "constraints": [],
            "budget": {"tool_calls": 5, "minutes": 5},
            "evidence_required": ["response"],
            "lease_seconds": 60,
        }
        worker_server = HarnessMCPServer(
            adapter,
            coordinator_token="secret-coord",
            bound_run="run-1",
            bound_worker="w1",
        )
        reply = worker_server.handle({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "add_intent", "arguments": {"packet": packet}},
        })
        assert reply is not None
        assert reply["result"]["structuredContent"]["error"] == "coordinator_auth"

        intent_server = HarnessMCPServer(
            adapter,
            coordinator_token="secret-coord",
            bound_run="run-1",
            bound_intent="intent-1",
        )
        reply2 = intent_server.handle({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "reopen", "arguments": {
                "run_id": "run-1",
                "intent_id": "intent-1",
                "reason": "unauthorized",
                "idempotency_key": "reopen-unauth-1",
            }},
        })
        assert reply2 is not None
        assert reply2["result"]["structuredContent"]["error"] == "coordinator_auth"
    finally:
        adapter.close()
        store.close()


def test_post_waf_block_skips_automatic_diagnostic_replay() -> None:
    calls: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            calls.append("POST")
            payload = b"Attention Required! | Cloudflare challenge-platform"
            self.send_response(403)
            self.send_header("Server", "cloudflare")
            self.send_header("Set-Cookie", "waf=1; Path=/")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        jar = http.cookiejar.CookieJar()
        obs = perform_observation(
            method="POST",
            url=f"{base}/submit",
            headers={},
            json_body={"amount": 10},
            cookie_jar=jar,
            timeout=5.0,
            max_bytes=65536,
            run_scope=[base],
            intent_scope=[base],
            parse_scope_entry=_parse_scope_entry,
            normalize_scope_path=_normalize_scope_path,
            network_guard=NetworkGuard(allow_private=True),
            include_lasr_headers=True,
        )
        assert obs.get("waf_blocked") is True
        assert obs.get("waf_trigger") == "unknown"
        assert obs["waf_diagnostic"]["attempted"] is False
        assert obs["waf_diagnostic"]["reason"] == "non-idempotent-method"
        assert len(calls) == 1
    finally:
        server.shutdown()
        server.server_close()


def test_proxy_mitm_key_permissions_and_thread_safe_cert_creation(tmp_path: Path) -> None:
    if not shutil.which("openssl"):
        pytest.skip("openssl unavailable")
    store = EventStore(tmp_path / "lasr.db")
    ca_dir = tmp_path / "ca"
    proxy = RecordingProxy(
        store=store,
        run_id="mitm-perms",
        scope=HuntScope.build("https://127.0.0.1:443"),
        identify=("X-Bug-Bounty", "tester"),
        mitm=True,
        mitm_ca_dir=ca_dir,
    )
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(proxy._mitm_leaf_context, "lab.example.test")
                for _ in range(4)
            ]
            contexts = [f.result(timeout=60) for f in futs]
        assert len({id(ctx) for ctx in contexts}) == 1
        assert stat.S_IMODE(os.stat(ca_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(ca_dir / "ca.key").st_mode) == 0o600
        assert stat.S_IMODE(os.stat(ca_dir / "lab.example.test.key").st_mode) == 0o600
        assert not (ca_dir / "lab.example.test.csr").exists()
        assert not (ca_dir / "lab.example.test.ext").exists()
    finally:
        store.close()


def test_camoufox_secondary_context_propagates_user_agent_and_tls_flag() -> None:
    captured: list[dict[str, Any]] = []

    class _FakeCtx:
        def route(self, _pattern: str, _fn: Any) -> None:
            return

    class _FakeBrowser:
        def new_context(self, **kwargs: Any) -> _FakeCtx:
            captured.append(dict(kwargs))
            return _FakeCtx()

    class _FakeDefaultCtx:
        browser = _FakeBrowser()

    backend = CamoufoxBackend(
        user_agent="CustomBrowser/2.0",
        ignore_https_errors=True,
    )
    backend._context = _FakeDefaultCtx()
    backend._contexts = {"default": backend._context}
    ctx = backend._resolve_context(actor="bob")
    assert ctx is not backend._context
    assert captured == [{
        "user_agent": "CustomBrowser/2.0",
        "ignore_https_errors": True,
    }]


def test_lease_advisory_locks_isolated_across_databases_and_pruned(tmp_path: Path) -> None:
    mgr_a = MutationLeaseManager(tmp_path / "a" / "leases.db")
    mgr_b = MutationLeaseManager(tmp_path / "b" / "leases.db")
    entered_b = threading.Event()
    release_a = threading.Event()

    def _hold_a() -> None:
        with mgr_a.resource_lock("run-1:intent-1"):
            release_a.wait(timeout=5.0)

    t = threading.Thread(target=_hold_a, daemon=True)
    t.start()
    time.sleep(0.05)
    try:
        with mgr_b.resource_lock("run-1:intent-1"):
            entered_b.set()
        assert entered_b.is_set()
    finally:
        release_a.set()
        t.join(timeout=5.0)

    key_a = (str(mgr_a._lock_dir.resolve()), )
    key_b = (str(mgr_b._lock_dir.resolve()), )
    remaining = [
        k for k in MutationLeaseManager._local_locks
        if k[0] in {key_a[0], key_b[0]}
    ]
    assert remaining == []


def test_shell_command_needs_net_checks_command_position_only() -> None:
    assert _shell_command_needs_net("echo offline") is False
    assert _shell_command_needs_net("echo curl wget probe") is False
    assert _shell_command_needs_net("# curl https://example.test\necho ok") is False
    assert _shell_command_needs_net("curl --version") is True
    assert _shell_command_needs_net("FOO=1 timeout -s KILL 5 /usr/bin/curl -s http://x") is True
    assert _shell_command_needs_net('echo "$(wget -qO- http://x)"') is True


def test_connect_pinned_addresses_prefers_ipv4_and_respects_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import lasr.network_guard as ng

    tried: list[tuple[str, float | None]] = []

    def fake_create(addr: tuple[str, int], timeout: float | None = None,
                    source_address: Any = None) -> Any:
        tried.append((addr[0], timeout))
        if addr[0] == "198.51.100.10":
            return "ok-socket"
        raise OSError("unreachable")

    monkeypatch.setattr(ng.socket, "create_connection", fake_create)
    sock = ng.connect_pinned_addresses(
        ["2606:4700:3035::1", "2606:4700:3035::2", "198.51.100.10"],
        443,
        timeout=6.0,
    )
    assert sock == "ok-socket"
    assert tried[0][0] == "198.51.100.10"
    assert tried[0][1] is not None and tried[0][1] <= 6.0


def test_pinning_proxy_allows_challenge_hosts_and_blocks_arbitrary_hosts() -> None:
    import socket as _socket
    from lasr.browser import _PinningProxy

    seen_hosts: list[str] = []

    class _Guard:
        def resolve_checked(self, host: str, port: int | None, scope: Any = None):
            seen_hosts.append(host)
            return False, "guard_reached", []

    scope = HuntScope.build("https://app.example.test")
    proxy = _PinningProxy(_Guard(), scope=scope).start()
    try:
        # Arbitrary out-of-scope host now reaches NetworkGuard: HTTPS
        # CONNECT tunnels are opaque to the proxy, so per-request scope
        # (navigations/WebSockets) is enforced by the Playwright route
        # guard post-TLS, while the proxy keeps never-list + DNS pinning.
        # The stub guard still rejects everything with 403.
        with _socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(
                b"CONNECT evil.example.test:443 HTTP/1.1\r\n"
                b"Host: evil.example.test:443\r\n\r\n")
            resp = s.recv(1024)
        assert b"403 Forbidden" in resp
        assert "evil.example.test" in seen_hosts

        # Challenge widget subresource passes scope gate into NetworkGuard.
        with _socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(
                b"CONNECT www.google.com:443 HTTP/1.1\r\n"
                b"Host: www.google.com:443\r\n\r\n")
            resp2 = s.recv(1024)
        assert b"403 Forbidden" in resp2  # blocked by stub _Guard
        assert "www.google.com" in seen_hosts

        # Tenant-prefixed AWS WAF SDK subdomain reaches the guard, and so
        # does a lookalike host (no proxy-side pattern gating anymore).
        aws_host = "ec1f5b747ca1.edge.captcha-sdk.awswaf.com"
        with _socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(
                f"CONNECT {aws_host}:443 HTTP/1.1\r\n"
                f"Host: {aws_host}:443\r\n\r\n".encode("ascii"))
            resp3 = s.recv(1024)
        assert b"403 Forbidden" in resp3  # blocked by stub _Guard
        assert aws_host in seen_hosts

        with _socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as s:
            s.sendall(
                b"CONNECT evil-awswaf.com:443 HTTP/1.1\r\n"
                b"Host: evil-awswaf.com:443\r\n\r\n")
            resp4 = s.recv(1024)
        assert b"403 Forbidden" in resp4
        assert "evil-awswaf.com" in seen_hosts
    finally:
        proxy.close()

    # extra_subresource_hosts is retained for API compatibility; the proxy
    # no longer gates by pattern, so both hosts reach the guard.
    seen_extra: list[str] = []

    class _Guard2:
        def resolve_checked(self, host: str, port: int | None, scope: Any = None):
            seen_extra.append(host)
            return False, "guard_reached", []

    proxy2 = _PinningProxy(
        _Guard2(), scope=scope,
        extra_subresource_hosts={"*.cdn.example.test", "*.test"},
    ).start()
    try:
        with _socket.create_connection(("127.0.0.1", proxy2.port), timeout=5) as s:
            s.sendall(
                b"CONNECT static.cdn.example.test:443 HTTP/1.1\r\n"
                b"Host: static.cdn.example.test:443\r\n\r\n")
            s.recv(1024)
        assert "static.cdn.example.test" in seen_extra

        with _socket.create_connection(("127.0.0.1", proxy2.port), timeout=5) as s:
            s.sendall(
                b"CONNECT random.test:443 HTTP/1.1\r\n"
                b"Host: random.test:443\r\n\r\n")
            s.recv(1024)
        assert "random.test" in seen_extra
    finally:
        proxy2.close()


def test_camoufox_browser_fetch_falls_back_to_context_request_cross_origin() -> None:
    calls: list[dict[str, Any]] = []

    class _FakeResp:
        status = 200
        ok = True
        url = "https://api.example.test/v1/me"
        headers = {"Content-Type": "application/json"}

        @staticmethod
        def text() -> str:
            return '{"user":"alice"}'

    class _FakeRequestAPI:
        def fetch(self, url: str, **kwargs: Any) -> _FakeResp:
            calls.append({"url": url, **kwargs})
            return _FakeResp()

    class _FakeCtx:
        request = _FakeRequestAPI()

    class _FakePage:
        url = "https://app.example.test/dashboard"
        context = _FakeCtx()

        def wait_for_load_state(self, *args: Any, **kwargs: Any) -> None:
            return

        def evaluate(self, _js: str) -> Any:
            raise AssertionError("cross-origin fetch should not fail in-page")

    backend = CamoufoxBackend(
        network_guard=NetworkGuard(resolver=lambda _h, _p: ["93.184.216.34"]),
    )
    backend._scope = HuntScope.build(
        "https://app.example.test", ["https://api.example.test"])
    out = backend.browser_fetch(
        _FakePage(),
        "https://api.example.test/v1/me",
        method="GET",
        headers={"X-Test": "1"},
    )
    assert out["status"] == 200
    assert out["transport"] == "context_request"
    assert '"alice"' in out["body"]
    assert calls and calls[0]["url"] == "https://api.example.test/v1/me"


def test_sync_session_exports_spa_headers_into_session_profile(tmp_path: Path) -> None:
    store, adapter = _make_adapter(tmp_path)

    class _CookieBackend:
        def start(self, *args: Any, **kwargs: Any) -> None:
            return

        def new_page(self, worker_key: str, actor: str = "default") -> Any:
            return object()

        def page_alive(self, _page: Any) -> bool:
            return True

        def cookies(self, _page: Any = None, actor: str = "default") -> list[dict[str, Any]]:
            return [{"name": "sid", "value": "cookie-val", "domain": "lab.invalid", "path": "/"}]

        def current_url(self, _page: Any) -> str:
            return "https://lab.invalid/"

        def drain_network(self, _page: Any = None) -> list[dict[str, Any]]:
            return []

        def close(self) -> None:
            return

    adapter._browser_backend_factory = lambda: _CookieBackend()
    try:
        tok = adapter.claim(
            run_id="run-1",
            intent_id="intent-1",
            worker_id="w1",
            idempotency_key="claim-sync-1",
        )["claim_token"]
        # Trigger browser initialization first via cookies action.
        adapter.observe_browser(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=tok, action="cookies", idempotency_key="b-cook-1",
        )
        synced = adapter.observe_browser(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=tok, action="sync_session",
            action_args={
                "direction": "export",
                "session_id": "actorA",
                "headers": {"X-API-KEY": "spa-secret-token-123"},
            },
            idempotency_key="b-sync-1",
        )
        assert synced["result"]["header_names"] == ["X-API-KEY"]
        assert "spa-secret-token-123" not in str(synced)
        pstore = adapter._session_profile_store("run-1")
        assert pstore is not None
        prof = pstore.get_profile("actorA")
        assert prof is not None
        assert prof["headers"]["X-API-KEY"] == "spa-secret-token-123"
    finally:
        adapter.close()
        store.close()


def test_mcp_session_claim_cache_and_local_coordinator(tmp_path: Path) -> None:
    store, adapter = _make_adapter(tmp_path)
    try:
        coord = HarnessMCPServer(
            adapter,
            coordinator_token="secret-coord",
            local_coordinator=True,
        )
        # Local coordinator can invoke coordinator tools without transcript token.
        add_res = coord.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "add_intent", "arguments": {"packet": {
                "schema_version": "0.1.0", "run_id": "run-1",
                "intent_id": "intent-cache", "idempotency_key": "task-cache-1",
                "target": "https://lab.invalid", "scope": ["https://lab.invalid"],
                "objective": "test session claim cache", "constraints": [],
                "budget": {"tool_calls": 10, "minutes": 5},
                "evidence_required": ["response"], "lease_seconds": 60,
            }}},
        })
        assert add_res is not None
        assert add_res["result"]["structuredContent"]["ok"] is True

        # Worker-bound server STILL denies coordinator tools even with local_coordinator=True.
        worker_bound = HarnessMCPServer(
            adapter,
            coordinator_token="secret-coord",
            bound_run="run-1",
            bound_worker="w1",
            local_coordinator=True,
        )
        denied = worker_bound.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "reopen", "arguments": {
                "run_id": "run-1", "intent_id": "intent-cache",
                "reason": "no", "idempotency_key": "reopen-denied-lc",
            }},
        })
        assert denied is not None
        assert denied["result"]["structuredContent"]["error"] == "coordinator_auth"

        # Claim once on coord server -> subsequent worker calls omit claim_token cleanly.
        claim_res = coord.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "claim", "arguments": {
                "run_id": "run-1", "intent_id": "intent-cache",
                "worker_id": "w1", "idempotency_key": "claim-cache-1",
            }},
        })
        assert claim_res is not None
        assert claim_res["result"]["structuredContent"]["claim_token"]

        hb_res = coord.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "heartbeat", "arguments": {
                "run_id": "run-1", "intent_id": "intent-cache",
                "worker_id": "w1", "idempotency_key": "hb-cache-1",
                "usage_delta": {"tool_calls": 1, "minutes": 0.1},
            }},
        })
        assert hb_res is not None
        assert hb_res["result"]["structuredContent"]["ok"] is True

        # Explicit wrong claim_token still fails fencing.
        bad_hb = coord.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "heartbeat", "arguments": {
                "run_id": "run-1", "intent_id": "intent-cache",
                "worker_id": "w1", "claim_token": "wrong-token",
                "idempotency_key": "hb-cache-bad",
            }},
        })
        assert bad_hb is not None
        assert bad_hb["result"]["structuredContent"]["error"] == "lease_lost"

        # Submit result without claim_token succeeds and evicts the cached token.
        sub_res = coord.handle({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "submit_result", "arguments": {
                "worker_id": "w1",
                "packet": {
                    "schema_version": "0.1.0", "run_id": "run-1",
                    "intent_id": "intent-cache", "idempotency_key": "sub-cache-1",
                    "status": "held", "summary": "done",
                    "evidence_refs": [], "negative_control_ref": None,
                    "coverage_delta": [], "blockers": ["check complete"],
                    "next_intent": None,
                    "usage_delta": {"tool_calls": 1, "minutes": 0.1},
                },
            }},
        })
        assert sub_res is not None
        assert sub_res["result"]["structuredContent"]["ok"] is True, sub_res
        assert ("run-1", "intent-cache", "w1") not in coord._session_claim_tokens
    finally:
        adapter.close()
        store.close()


def test_race_check_hydrates_session_headers_and_cookies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import lasr.concurrency_verifier as cv

    captured: dict[str, Any] = {}

    def fake_race(**kwargs: Any) -> dict[str, Any]:
        captured.update(kwargs)
        return {
            "url": kwargs["url"],
            "method": kwargs["method"],
            "protocol": "http11",
            "count": 2,
            "responses": [{"status": 200}, {"status": 200}],
            "status_counts": {"200": 2},
            "spread_ms": 1.0,
            "potential_concurrency_issue": False,
        }

    monkeypatch.setattr(cv, "run_last_byte_sync", fake_race)
    store, adapter = _make_adapter(tmp_path)
    try:
        adapter.import_session(
            run_id="run-1",
            session_id="actorA",
            headers={"X-API-KEY": "race-key-99"},
            cookies=[{
                "name": "sid", "value": "race-cookie",
                "domain": "lab.invalid", "path": "/",
            }],
        )
        tok = adapter.claim(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            idempotency_key="claim-race-sess-1",
        )["claim_token"]
        res = adapter.race_check(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=tok, url="https://lab.invalid/checkout",
            session_id="actorA", count=2,
        )
        assert res["status_counts"] == {"200": 2}
        assert captured["headers"]["X-API-KEY"] == "race-key-99"
        assert "sid=race-cookie" in captured["headers"]["Cookie"]
    finally:
        adapter.close()
        store.close()
