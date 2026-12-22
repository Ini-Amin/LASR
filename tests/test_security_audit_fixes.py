"""Regression tests for deep security, concurrency, and performance audit fixes."""
from __future__ import annotations

import base64
import concurrent.futures
import http.client
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from lasr import provider_settings
from lasr.browser import BrowserTool
from lasr.dashboard import ApprovalQueue, DashboardServer
from lasr.dashboard_actions import ActionError, DashboardActions
from lasr.evidence_crypto import (
    EvidenceDecryptionError,
    MAGIC_V2,
    MAGIC_V3,
    encrypt_event_payload,
)
from lasr.gate import ExecutionGate, ShellPolicy
from lasr.graph import SurfaceGraph
from lasr.network_guard import NetworkGuard
from lasr.policy import PolicyGate
from lasr.provider_settings import ProviderStore, probe_connection
from lasr.proxy_pool import ProxyPool, redact_proxy_url
from lasr.roe import RoE
from lasr.runtime_context import compile_state_buckets
from lasr.runtime_security import NeverList, docker_argv
from lasr.snapshots import SnapshotManager
from lasr.store import EventStore
from lasr.taint import TaintTracker
from lasr.task_runtime import BudgetLimits, ScopedBudgetBook, ScopedBudgetExceeded
from lasr.tls_fingerprint import SENSITIVE_REDIRECT_HEADERS, send_curl_cffi
from lasr.tools import HuntScope, ToolExecutor
from lasr.waf import parse_cookie_items


def _make_roe(
    *,
    hosts: list[str],
    paths: list[str] = ["/api"],
    tools: list[str] = ["http_request", "browser", "shell", "auth_diff"],
    methods: list[str] = ["GET", "POST"],
) -> RoE:
    return RoE({
        "schema_version": 1,
        "allowed_hosts": hosts,
        "allowed_methods": methods,
        "allowed_path_prefixes": paths,
        "allowed_tools": tools,
        "valid_until": "2099-01-01T00:00:00Z",
    })


def _http_call(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(
        url, data=body, headers=headers or {}, method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return (
                resp.status,
                {k.lower(): v for k, v in resp.headers.items()},
                resp.read(),
            )
    except urllib.error.HTTPError as exc:
        return (
            exc.code,
            {k.lower(): v for k, v in exc.headers.items()},
            exc.read(),
        )


def test_dashboard_evidence_rejects_svg_and_sandboxes_raster(tmp_path: Path):
    db = tmp_path / "dash.db"
    store = EventStore(db)
    svg_sha = store.put_evidence(
        b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>",
        "image/svg+xml",
        run_id="run-1",
        tool="browser",
    )
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    png_sha = store.put_evidence(
        png_bytes,
        "image/png",
        run_id="run-1",
        tool="browser",
    )
    store.close()

    server = DashboardServer(db, host="127.0.0.1", port=0, run_id="run-1").start()
    try:
        status, _, payload = _http_call(f"{server.base_url}/api/evidence/{svg_sha}?run_id=run-1")
        assert status == 415
        assert "raster image" in json.loads(payload.decode())["error"].lower()

        status, headers, raw = _http_call(f"{server.base_url}/api/evidence/{png_sha}?run_id=run-1")
        assert status == 200
        assert raw == png_bytes
        assert headers.get("content-type") == "image/png"
        assert "sandbox" in headers.get("content-security-policy", "")
        assert headers.get("content-disposition") == "inline"
    finally:
        server.close()


def test_approval_queue_and_http_reject_path_traversal(tmp_path: Path):
    queue = ApprovalQueue(tmp_path / "approvals")
    canary = tmp_path / "escape.json"
    canary.write_text("keep", encoding="utf-8")
    for bad_id in ("", "../escape", "a/b", "a\\b", "a..b", "x" * 65, "id with space"):
        with pytest.raises(ValueError, match="request_id"):
            queue.request({"request_id": bad_id, "tool": "shell"})
        assert queue.decision(bad_id) is None
        with pytest.raises(ValueError, match="request_id"):
            queue.decide(bad_id, True)
        queue.cancel(bad_id)
    assert canary.read_text(encoding="utf-8") == "keep"

    db = tmp_path / "dash.db"
    EventStore(db).close()
    server = DashboardServer(db, host="127.0.0.1", port=0).start()
    try:
        status, _, body = _http_call(
            f"{server.base_url}/api/approvals/..%2Fescape",
            method="POST",
            body=json.dumps({"approved": True}).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert status == 400
        assert "request_id" in json.loads(body.decode())["error"]
        assert not (tmp_path / "escape.decision.json").exists()
    finally:
        server.close()


def test_dashboard_blocks_cross_port_origin_referer_fetch_site_and_plain_content_type(
    tmp_path: Path,
):
    db = tmp_path / "dash.db"
    EventStore(db).close()
    server = DashboardServer(db, host="127.0.0.1", port=0).start()
    try:
        other_port = server.port + 1 if server.port < 65000 else server.port - 1
        body = json.dumps({"command": "message", "text": "hi"}).encode()

        # Cross-port loopback Origin must be rejected.
        status, _, _ = _http_call(
            f"{server.base_url}/api/steer",
            method="POST",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{other_port}",
            },
        )
        assert status == 403

        # Sec-Fetch-Site cross-site and same-site blocked on mutating endpoints.
        for site in ("cross-site", "same-site"):
            status, _, _ = _http_call(
                f"{server.base_url}/api/steer",
                method="POST",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Sec-Fetch-Site": site,
                },
            )
            assert status == 403

        # Cross-port Referer without Origin blocked on mutating endpoints.
        status, _, _ = _http_call(
            f"{server.base_url}/api/steer",
            method="POST",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Referer": f"http://127.0.0.1:{other_port}/evil.html",
            },
        )
        assert status == 403

        # Non-JSON Content-Type (simple CORS/form CSRF) rejected with 415.
        status, _, _ = _http_call(
            f"{server.base_url}/api/steer",
            method="POST",
            body=body,
            headers={"Content-Type": "text/plain"},
        )
        assert status == 415

        # Host header with mismatched port rejected with 403.
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        conn.putrequest("GET", "/api/health", skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{other_port}")
        conn.endheaders()
        resp = conn.getresponse()
        assert resp.status == 403
        conn.close()
    finally:
        server.close()


def test_dashboard_actions_propagates_control_dir_and_validates_target(tmp_path: Path):
    db = tmp_path / "dash.db"
    EventStore(db).close()
    custom_control = tmp_path / "custom-control"
    server = DashboardServer(
        db, host="127.0.0.1", port=0, control_dir=custom_control,
    )
    try:
        assert server.actions.control_dir == custom_control
    finally:
        server.close()

    actions = DashboardActions(db, control_dir=custom_control)
    try:
        with pytest.raises(ActionError) as exc_info:
            actions.launch_hunt(
                {"target": "https://good.example@evil.example/app", "goal": "audit"},
                ProviderStore(tmp_path / "providers.json"),
            )
        assert exc_info.value.status == 400
    finally:
        actions.close()


def test_probe_connection_refuses_cross_host_saved_api_key_exfiltration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    received_headers: list[dict[str, str]] = []

    class CaptureHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            received_headers.append({k.lower(): v for k, v in self.headers.items()})
            body = json.dumps({"data": [{"id": "m1"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), CaptureHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_address[1]
        store = ProviderStore(tmp_path / "providers.json")
        store.save({
            "version": 1,
            "connections": {
                "cloud": {
                    "protocol": "openai",
                    "base_url": "https://api.openai.com/v1",
                    "api_key": "sk-top-secret-key",
                    "api_key_env": "",
                    "preset": "openai",
                    "last_check": None,
                },
            },
            "profiles": {},
            "routing": {
                "planner": "", "reviewer": "", "reviewer_enabled": False,
                "workers": [], "specialists": {}, "fallback": "",
            },
        })
        result = probe_connection(
            store,
            {"name": "cloud", "base_url": f"http://127.0.0.1:{port}/v1"},
        )
        assert result["ok"] is False
        assert "different host" in result["message"].lower()
        assert received_headers == []

        # Also check env-backed credential cannot be sent to a different host.
        monkeypatch.setenv("LASR_TEST_PROBE_SECRET", "sk-env-secret")
        store.save({
            "version": 1,
            "connections": {
                "cloud_env": {
                    "protocol": "openai",
                    "base_url": "https://api.openai.com/v1",
                    "api_key": "",
                    "api_key_env": "LASR_TEST_PROBE_SECRET",
                    "preset": "openai",
                    "last_check": None,
                },
            },
            "profiles": {},
            "routing": {
                "planner": "", "reviewer": "", "reviewer_enabled": False,
                "workers": [], "specialists": {}, "fallback": "",
            },
        })
        env_result = probe_connection(
            store,
            {"name": "cloud_env", "base_url": f"http://127.0.0.1:{port}/v1"},
        )
        assert env_result["ok"] is False
        assert received_headers == []
        assert provider_settings._url_host("https://api.openai.com/v1") == "api.openai.com"
    finally:
        srv.shutdown()
        srv.server_close()


def test_event_store_v3_crypto_speed_tamper_and_legacy_v2_compat(tmp_path: Path):
    db = tmp_path / "enc.db"
    store = EventStore(db, evidence_key="master-passphrase")
    try:
        t0 = time.perf_counter()
        for i in range(100):
            store.append("perf.event", {"run_id": "r1", "idx": i})
        events = store.list_events(limit=200)
        ok, err = store.verify_chain()
        elapsed = time.perf_counter() - t0
        assert len(events) == 100
        assert ok is True and err is None
        assert elapsed < 2.0

        # Verify events use MAGIC_V3 while evidence_blobs stays MAGIC_V2.
        raw_payload = store._db.execute(
            "SELECT payload_json FROM events WHERE seq=1",
        ).fetchone()["payload_json"]
        assert base64.b64decode(raw_payload).startswith(MAGIC_V3)

        sha = store.put_evidence(b"hello evidence", "text/plain", run_id="r1")
        raw_blob = store._db.execute(
            "SELECT content FROM evidence_blobs WHERE sha256=?", (sha,),
        ).fetchone()["content"]
        assert bytes(raw_blob).startswith(MAGIC_V2)

        # Simulate a legacy MAGIC_V2 event row in the same database and ensure
        # decryption remains backward compatible alongside MAGIC_V3 rows.
        legacy_created = "2026-01-01T00:00:00+00:00"
        legacy_ct = encrypt_event_payload(
            json.dumps({"run_id": "r1", "legacy": True}),
            b"master-passphrase",
            event_id="legacy-evt-1",
            event_type="legacy.event",
            created_at=legacy_created,
        )
        assert base64.b64decode(legacy_ct).startswith(MAGIC_V2)
        store._db.execute(
            "INSERT INTO events(event_id,event_type,created_at,payload_json,"
            "previous_hash,event_hash,idempotency_key,payload_encrypted) "
            "VALUES(?,?,?,?,?,?,?,1)",
            ("legacy-evt-1", "legacy.event", legacy_created,
             legacy_ct, "0" * 64, "f" * 64, None),
        )
        store._db.commit()
        legacy_rows = store.events_by_type("legacy.event")
        assert len(legacy_rows) == 1
        assert legacy_rows[0].payload == {"run_id": "r1", "legacy": True}
    finally:
        store.close()

    wrong = EventStore(db, evidence_key="wrong-passphrase")
    try:
        with pytest.raises(EvidenceDecryptionError):
            wrong.list_events(limit=10)
    finally:
        wrong.close()


def test_docker_argv_flags_and_codemode_allowlist(tmp_path: Path):
    argv = docker_argv(
        tmp_path,
        ["python3", "-"],
        image="python:3.12-alpine",
        network="none",
        interactive=True,
        env={"HTTP_PROXY": "http://127.0.0.1:8080", "LASR_RUN_ID": "r1"},
        memory_bytes=128 * 1024 * 1024,
    )
    assert "-i" in argv
    assert "--memory" in argv
    assert str(128 * 1024 * 1024) in argv
    assert argv.count("-e") == 2
    assert "HTTP_PROXY" in argv and "LASR_RUN_ID" in argv
    assert "HTTP_PROXY=http://127.0.0.1:8080" not in argv

    store = EventStore(tmp_path / "cm.db")
    try:
        executor = ToolExecutor(
            store=store,
            run_id="r-cm",
            workspace=tmp_path / "ws",
            scope=HuntScope(["127.0.0.1"]),
            codemode_enabled=True,
        )
        res = executor.execute(
            "execute_code",
            {
                "code": (
                    "r = abstain('insufficient signal')\n"
                    "print(r.get('abstained') or r.get('status') or r.get('error'))\n"
                ),
            },
            {"role": "worker", "intent_id": "i1"},
        )
        assert res.get("error") is None
        assert "disallowed_inner_tool" not in str(res.get("stdout", ""))
        assert "tool_not_allowed" not in str(res.get("stdout", ""))
    finally:
        store.close()


def test_roe_blocks_double_encoded_and_backslash_traversal_and_allows_q_param():
    roe = _make_roe(hosts=["app.example"], paths=["/api"])
    for blocked in (
        "https://app.example/admin",
        "https://app.example/api/../admin",
        "https://app.example/api/%2e%2e/admin",
        "https://app.example/api/%252e%252e/admin",
        "https://app.example/api/..\\admin",
        "https://app.example@evil.example/api/items",
    ):
        decision = roe.evaluate("http_request", {"url": blocked})
        assert not decision.allowed, f"expected {blocked} to be denied"

    # Regression for bug where 'q' in query string falsely triggered denial.
    allowed = roe.evaluate("http_request", {"url": "https://app.example/api/search?q=hello"})
    assert allowed.allowed


def test_shell_policy_and_gate_enforce_curl_wget_flags_roe_never_list_and_auth_diff(
    tmp_path: Path,
):
    scope = HuntScope(["app.example", "blocked.app.example"])
    policy = ShellPolicy()
    for cmd in (
        "curl --noproxy '*' https://app.example/",
        "curl --next https://app.example/",
        "curl -: https://app.example/",
        "curl --netrc https://app.example/",
        "wget --execute=http_proxy=off https://app.example/",
        "wget -e robots=off https://app.example/",
        "wget -i urls.txt",
        "wget --no-proxy https://app.example/",
    ):
        res = policy.validate(cmd, scope, ("X-Bug-Bounty", "tester"))
        assert not res.ok, f"expected command blocked: {cmd}"

    store = EventStore(tmp_path / "gate.db")
    try:
        roe = _make_roe(hosts=["app.example", "blocked.app.example"], paths=["/api"])
        never = NeverList(hosts=("blocked.app.example",))
        gate = ExecutionGate(
            store=store,
            run_id="r-gate",
            scope=scope,
            identify=("X-Bug-Bounty", "tester"),
            workspace=tmp_path / "ws",
            never_list=never,
            roe=roe,
        )
        # Shell URLs must respect RoE and NeverList.
        d1 = gate.check("shell", {"command": "curl https://app.example/admin"})
        assert not d1.allowed
        d2 = gate.check("shell", {"command": "curl https://blocked.app.example/api/ok"})
        assert not d2.allowed

        # auth_diff setup_steps URLs must respect RoE and NeverList.
        d3 = gate.check(
            "auth_diff",
            {
                "url": "https://app.example/api/profile",
                "setup_steps": [{"url": "https://app.example/admin"}],
            },
        )
        assert not d3.allowed
        d4 = gate.check(
            "auth_diff",
            {
                "url": "https://app.example/api/profile",
                "setup_steps": [{"url": "https://blocked.app.example/api/login"}],
            },
        )
        assert not d4.allowed
    finally:
        store.close()


def test_http_redirects_respect_roe_and_tls_fingerprint_strips_cookie_and_checks_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    import sys
    import types

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/start":
                self.send_response(302)
                self.send_header("Location", "/admin")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"SECRET_ADMIN_DATA")

        def log_message(self, *args: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), RedirectHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    store = EventStore(tmp_path / "redir.db")
    try:
        port = srv.server_address[1]
        roe = _make_roe(hosts=["127.0.0.1"], paths=["/api"])
        executor = ToolExecutor(
            store=store,
            run_id="r-redir",
            workspace=tmp_path / "ws",
            scope=HuntScope(["127.0.0.1"]),
            roe=roe,
            network_guard=NetworkGuard(allow_private=True),
        )
        res = executor.execute(
            "http_request",
            {"url": f"http://127.0.0.1:{port}/api/start"},
            {"role": "worker", "intent_id": "i1"},
        )
        assert "SECRET_ADMIN_DATA" not in str(res.get("body", ""))
        assert res.get("status") == 302

        assert "cookie" in SENSITIVE_REDIRECT_HEADERS

        # Fake curl_cffi backend verifying url_allowed blocks redirect before hop.
        class _Resp:
            def __init__(self, status: int, headers: dict[str, str], content: bytes = b""):
                self.status_code = status
                self.headers = headers
                self._content = content

            def iter_content(self):
                if self._content:
                    yield self._content

            def close(self) -> None:
                pass

        seen_urls: list[str] = []

        class _Session:
            def __init__(self) -> None:
                self.cookies = types.SimpleNamespace(jar=None)

            def request(self, method: str, url: str, **kwargs: Any) -> _Resp:
                seen_urls.append(url)
                if url.endswith("/api/start"):
                    return _Resp(302, {"Location": "/admin"})
                return _Resp(200, {}, b"ADMIN")

            def close(self) -> None:
                pass

        fake_pkg = types.ModuleType("curl_cffi")
        fake_req = types.ModuleType("curl_cffi.requests")
        fake_req.Session = _Session  # type: ignore[attr-defined]
        fake_pkg.requests = fake_req  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "curl_cffi", fake_pkg)
        monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_req)

        out = send_curl_cffi(
            method="GET",
            url="https://app.example/api/start",
            headers={"Cookie": "sid=secret"},
            body=None,
            timeout=5.0,
            max_bytes=4096,
            follow_redirects=True,
            profile="chrome124",
            host_allowed=lambda h: h == "app.example",
            url_allowed=lambda target, _m: not target.endswith("/admin"),
        )
        assert out["status"] == 302
        assert seen_urls == ["https://app.example/api/start"]
        assert out.get("blocked_redirect", {}).get("url") == "https://app.example/admin"
    finally:
        store.close()
        srv.shutdown()
        srv.server_close()


def test_proxy_redaction_and_pool_snapshot():
    redacted = redact_proxy_url("http://alice:supersecret@proxy.example:8080/path")
    assert "supersecret" not in redacted
    assert "alice" not in redacted
    assert "proxy.example:8080" in redacted

    pool = ProxyPool.from_value(["http://user:pw123@proxy1.example:8080"])
    snap = pool.snapshot()
    assert "pw123" not in json.dumps(snap)
    assert "proxy1.example:8080" in json.dumps(snap)


def test_waf_browser_handoff_respects_gate_and_set_cookie_parser_handles_expires(
    tmp_path: Path,
):
    items = parse_cookie_items(
        "cf_clearance=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, "
        "aws-waf-token=tok999; Path=/",
        clearance_only=True,
    )
    assert items == [
        {"name": "cf_clearance", "value": "abc123"},
        {"name": "aws-waf-token", "value": "tok999"},
    ]

    # End-to-end check: when PolicyGate denies browser tool, WAF auto-handoff
    # routes through ExecutionGate and NEVER invokes browser.execute directly.
    called_browser: list[Any] = []

    class _FakeBrowser:
        host_registry: Any = None
        pacer: Any = None
        identities: Any = None
        waf: Any = None
        never_list: Any = None
        roe: Any = None

        def execute(self, args: dict[str, Any], context: dict[str, Any] | None = None):
            called_browser.append((args, context))
            return {"action": "solve", "cleared": True}

    class ChallengeHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"<html><title>Just a moment...</title>cf-turnstile</html>"
            self.send_response(403)
            self.send_header("Server", "cloudflare")
            self.send_header("cf-mitigated", "challenge")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), ChallengeHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    store = EventStore(tmp_path / "waf.db")
    try:
        port = srv.server_address[1]
        policy = PolicyGate({"tools": {"deny": ["browser"]}})
        executor = ToolExecutor(
            store=store,
            run_id="r-waf",
            workspace=tmp_path / "ws",
            scope=HuntScope(["127.0.0.1"]),
            browser=_FakeBrowser(),
            policy=policy,
            network_guard=NetworkGuard(allow_private=True),
        )
        # Escalate through the WAF ladder until handoff is attempted.
        last: dict[str, Any] = {}
        for i in range(6):
            last = executor.execute(
                "http_request",
                {"url": f"http://127.0.0.1:{port}/p{i}"},
                {"role": "worker", "intent_id": "i1"},
            )
            if last.get("_waf_handoff"):
                break
        assert last.get("_waf_handoff", {}).get("attempted") is True
        assert last.get("_waf_handoff", {}).get("cleared") is False
        assert called_browser == []
    finally:
        store.close()
        srv.shutdown()
        srv.server_close()


def test_browser_tool_enforces_strict_url_never_list_and_roe(tmp_path: Path):
    class _StubBackend:
        def start(self, scope: Any, identify: Any, workspace: Any) -> None:
            pass

        def new_page(self, worker_key: str) -> dict[str, Any]:
            return {"alive": True, "url": ""}

        def close_page(self, page: Any) -> None:
            page["alive"] = False

        def page_alive(self, page: Any) -> bool:
            return bool(page.get("alive"))

        def goto(self, page: Any, url: str) -> dict[str, Any]:
            page["url"] = url
            return {"url": url, "title": "ok", "status": 200}

        def current_url(self, page: Any) -> str:
            return str(page.get("url") or "")

        def close(self) -> None:
            pass

    store = EventStore(tmp_path / "br.db")
    try:
        roe = _make_roe(hosts=["app.example", "never.example"], paths=["/api"])
        never = NeverList(hosts=("never.example",))
        browser = BrowserTool(
            store=store,
            run_id="r-br",
            workspace=tmp_path / "ws",
            scope=HuntScope(["app.example", "never.example"]),
            backend=_StubBackend(),
            never_list=never,
            roe=roe,
        )
        try:
            r1 = browser.execute({"action": "goto", "url": "https://app.example@evil.example/api"})
            assert r1["error"] == "invalid_url"
            r2 = browser.execute({"action": "goto", "url": "https://never.example/api"})
            assert r2["error"] == "never_listed"
            r3 = browser.execute({"action": "goto", "url": "https://app.example/admin"})
            assert r3["error"] == "roe_denied"
        finally:
            browser.close()
    finally:
        store.close()


def test_taint_encrypted_store_scoped_budget_state_buckets_and_concurrent_graph(
    tmp_path: Path,
):
    # 1. TaintTracker on encrypted EventStore must decrypt labels cleanly.
    store = EventStore(tmp_path / "taint.db", evidence_key="secret-k")
    try:
        tracker = TaintTracker(store, "run-taint")
        tracker.mark(origin="http_request", reason="honeypot", source_sha256="abc123")
        assert tracker.is_evidence_tainted("abc123") is True
        assert len(tracker.labels()) == 1

        # 2. Concurrent graph projection + snapshot creation + event appends under lock.
        graph = SurfaceGraph(store)
        snaps = SnapshotManager(store)
        errors: list[Exception] = []

        def writer(start: int) -> None:
            try:
                for i in range(start, start + 15):
                    graph.upsert_node(f"host:{i}", "host", f"h{i}.example")
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        def snap_worker() -> None:
            try:
                for _ in range(5):
                    sid = snaps.create_graph_snapshot(graph)
                    assert snaps.verify(sid)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(writer, 0), pool.submit(writer, 100), pool.submit(snap_worker)]
            for fut in futs:
                fut.result(timeout=15)
        assert not errors
    finally:
        store.close()

    # 3. ScopedBudgetBook records provider usage even if engagement limit trips.
    book = ScopedBudgetBook(
        engagement=BudgetLimits(max_tokens=10),
        providers={"openai": {"max_tokens": 100}},
    )
    with pytest.raises(ScopedBudgetExceeded):
        book.record_usage("openai", tokens=15, cost_usd=0.02)
    prov = book.provider_summary("openai")
    assert prov is not None
    assert prov["tokens"] == 15.0
    assert prov["cost_usd"] == pytest.approx(0.02)

    # 4. compile_state_buckets must not collide untitled entries across buckets.
    selected, _findings, _report = compile_state_buckets(
        {
            "notes": [{"text": "first bucket entry"}],
            "observations": [{"text": "second bucket entry"}],
        },
        char_budget=5000,
    )
    assert len(selected["notes"]) == 1
    assert len(selected["observations"]) == 1
