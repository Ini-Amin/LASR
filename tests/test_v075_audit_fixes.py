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
