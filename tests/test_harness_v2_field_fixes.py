"""Regression tests for all 12 real-world harness/blackboard field fixes.

Covers mutating HTTP methods (POST/PUT/PATCH/DELETE), caller User-Agent &
custom identification headers, stateful session cookie jars, non-secret
cryptographic auth_fingerprints, honest computed_proof_level, JSON quote
matching in blackboard, measured vs self-reported coverage/usage, strict
scope port pinning, operator proxy + bounded retry/backoff, complete MCP
tool schemas + optional idempotency_key, and runtime git/version stamps.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.blackboard import Blackboard
from lasr.harness import (HarnessAdapter, _normalize_scope_path,
                          _parse_scope_entry, scope_entry_allowed)
from lasr.harness_mcp import HarnessMCPServer
from lasr.harness_observation import url_within_scope
from lasr.store import EventStore
from lasr.url_policy import parse_strict_url


class _MayaStyleLab(BaseHTTPRequestHandler):
    state: dict[str, object] = {}

    def log_message(self, *args):  # noqa: ANN002
        pass

    def _send_json(self, status: int, payload: dict,
                   headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8")) if raw else {}

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/echo-headers":
            self._send_json(200, {
                "user_agent": self.headers.get("User-Agent", ""),
                "x_lasr": self.headers.get("X-LASR-Observation", ""),
                "x_bounty": self.headers.get("X-Bug-Bounty", ""),
                "cookie": self.headers.get("Cookie", ""),
            })
        elif path == "/api/flaky":
            count = int(self.state.get("flaky_calls", 0)) + 1
            self.state["flaky_calls"] = count
            if count < 2:
                self._send_json(429, {"error": "rate_limited"},
                                {"Retry-After": "0"})
            else:
                self._send_json(200, {"ok": True, "attempt": count})
        elif path == "/api/me":
            cookie = self.headers.get("Cookie", "")
            if "sid=alice-session-secret" in cookie:
                self._send_json(200, {"actor": "alice", "enabled": True})
            elif "sid=bob-session-secret" in cookie:
                self._send_json(200, {"actor": "bob", "enabled": True})
            else:
                self._send_json(401, {"error": "unauthenticated"})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        body = self._read_json()
        if path == "/api/login":
            user = str(body.get("user") or "")
            self._send_json(
                200, {"logged_in": user},
                {"Set-Cookie": f"sid={user}-session-secret; Path=/; HttpOnly"})
        elif path == "/api/orders/bob-order/refund":
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            if "alice-token-secret" in auth or "alice-session-secret" in cookie:
                self._send_json(
                    200,
                    {"name": "bob-order", "enabled": True, "refunded": True,
                     "amount": body.get("amount", 0)})
            else:
                self._send_json(403, {"error": "forbidden_unauth"})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_PATCH(self):  # noqa: N802
        body = self._read_json()
        self._send_json(200, {"patched": True, "fields": sorted(body.keys())})

    def do_DELETE(self):  # noqa: N802
        self._send_json(200, {"deleted": True, "path": self.path})


class _ForwardProxy(BaseHTTPRequestHandler):
    hits: list[str] = []

    def log_message(self, *args):  # noqa: ANN002
        pass

    def do_GET(self):  # noqa: N802
        import urllib.request
        type(self).hits.append(self.path)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            self.path,
            headers={"User-Agent": self.headers.get("User-Agent", "proxy")})
        with opener.open(req, timeout=5) as resp:
            body = resp.read()
            self.send_response(resp.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Proxied-By", "operator-proxy")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


@pytest.fixture()
def maya_lab():
    _MayaStyleLab.state = {}
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MayaStyleLab)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _setup_adapter(tmp_path, scope: list[str]):
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(run_id="run-m", target="127.0.0.1", scope=scope)
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": "run-m", "intent_id": "int-1",
        "idempotency_key": "intent-key-0001", "target": "127.0.0.1",
        "scope": scope, "objective": "Verify write IDOR & auth flows",
        "constraints": [],
        "budget": {"tool_calls": 20, "minutes": 10, "tokens": 5000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 120,
    })
    claim = adapter.claim(run_id="run-m", intent_id="int-1",
                          worker_id="w1", idempotency_key="claim-key-0001")
    return adapter, store, claim


def test_mutating_methods_sessions_auth_fingerprints_and_cross_id_proof(
    tmp_path, maya_lab
):
    adapter, store, claim = _setup_adapter(tmp_path, ["127.0.0.1/api"])
    try:
        # #3: Stateful login -> authenticated check via session_id cookie jar.
        login = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/login", method="POST",
            json_body={"user": "alice", "password": "raw-login-secret-99"},
            session_id="alice", identity_label="alice")
        assert login["http_status"] == 200
        assert "raw-login-secret-99" not in store.get_evidence(
            login["sha256"]).decode("utf-8")
        assert login["observation"]["session_cookie_names"] == ["sid"]

        me = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/me", method="GET",
            session_id="alice", identity_label="alice")
        assert me["http_status"] == 200
        assert '"actor":"alice"' in me["observation"]["body"]
        assert "alice-session-secret" not in store.get_evidence(
            me["sha256"]).decode("utf-8")

        # #1 & #4: POST write IDOR with redacted headers + non-secret auth_fingerprints.
        post_idor = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/orders/bob-order/refund", method="POST",
            headers={"Authorization": "Bearer alice-token-secret"},
            json_body={"amount": 500},
            identity_label="alice")
        assert post_idor["http_status"] == 200
        assert post_idor["observation"]["request_headers"]["Authorization"] == "[REDACTED]"
        alice_fp = post_idor["auth_fingerprints"]["authorization"]
        assert alice_fp.startswith("fp:")

        # Negative control with distinct identity (Bob / unauth) -> 403.
        neg_ctrl = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/orders/bob-order/refund", method="POST",
            kind="negative_control",
            headers={"Authorization": "Bearer other-token-secret"},
            json_body={"amount": 500},
            identity_label="charlie")
        assert neg_ctrl["http_status"] == 403
        charlie_fp = neg_ctrl["auth_fingerprints"]["authorization"]
        assert charlie_fp != alice_fp

        # PATCH & DELETE work directly without any opt-in allowance gate.
        patched = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/orders/1", method="PATCH",
            json_body={"status": "void"})
        assert patched["http_status"] == 200
        deleted = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/orders/1", method="DELETE")
        assert deleted["http_status"] == 200

        # #7: Raw JSON quote with double-quotes matches inside JSON observation blob
        # in BOTH Blackboard._validate_evidence AND IndependentEvidenceVerifier!
        bb = Blackboard(store, run_id="run-m")
        bb.add_fact(
            text="Alice refunded Bob's order",
            source="target_response",
            evidence_sha256=post_idor["sha256"],
            quote='{"name":"bob-order","enabled":true,"refunded":true,"amount":500}',
            intent_id="int-1", role="worker")

        adapter.submit_result({
            "schema_version": "0.1.0", "run_id": "run-m", "intent_id": "int-1",
            "idempotency_key": "result-key-0001", "status": "confirmed",
            "summary": "Cross-user POST refund IDOR verified",
            "evidence_refs": [post_idor["evidence_ref"]],
            "negative_control_ref": neg_ctrl["evidence_ref"],
            "coverage_delta": [{
                "host": "127.0.0.1", "method": "POST",
                "path": "/api/orders/bob-order/refund",
                "test_class": "access_control", "status": "finding",
            }],
            "blockers": [], "next_intent": None,
            "usage": {"tool_calls": 6, "minutes": 1, "tokens": 500},
        }, worker_id="w1", claim_token=claim["claim_token"])

        # #6: record_finding computes proof_level=3 + lasr_cross_identity_diff honestly.
        finding = adapter.record_finding(
            run_id="run-m", intent_id="int-1",
            idempotency_key="finding-key-0001",
            finding={
                "finding_id": "f-idor-post",
                "title": "Cross-account POST refund IDOR",
                "severity": "high",
                "description": "Alice refunded Bob's order",
                "verification_method": "LASR observe_http cross-identity diff",
                "evidence_ref": post_idor["evidence_ref"],
                "evidence_quote": '{"name":"bob-order","enabled":true,"refunded":true,"amount":500}',
                "negative_control_ref": neg_ctrl["evidence_ref"],
                "proof_level": 3,
                "caller_privilege": "user",
                "upstream_verified": True,
                "stubbed_components": [],
            })
        assert finding["status"] == "confirmed"
        assert finding["computed_proof_level"] == 3
        assert finding["upstream_verification_basis"] == "lasr_cross_identity_diff"

        # #8 & #12: status/coverage separate LASR-measured vs self-reported & include runtime_build.
        st = adapter.status("run-m")
        assert st["runtime_build"]["lasr_version"]
        assert st["measured_usage"]["observations"] == 6
        assert st["measured_usage"]["mutating_observations"] == 5
        assert len(st["measured_coverage"]) >= 5
        cov = adapter.coverage("run-m")
        assert cov["measured_usage"]["observations"] == 6
    finally:
        store.close()


def test_self_attested_negative_control_cannot_claim_proof_level_3(
    tmp_path, maya_lab
):
    adapter, store, claim = _setup_adapter(tmp_path, ["127.0.0.1/api"])
    try:
        obs = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/orders/bob-order/refund", method="POST",
            headers={"Authorization": "Bearer alice-token-secret"},
            json_body={"amount": 1})
        # Negative control uploaded by worker (not observed by LASR).
        worker_neg = adapter.record_evidence(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            content=b"worker claimed 403", kind="negative_control",
            idempotency_key="worker-neg-0001")
        adapter.submit_result({
            "schema_version": "0.1.0", "run_id": "run-m", "intent_id": "int-1",
            "idempotency_key": "result-key-0002", "status": "confirmed",
            "summary": "single obs + worker negative control",
            "evidence_refs": [obs["evidence_ref"]],
            "negative_control_ref": worker_neg["evidence_ref"],
            "coverage_delta": [], "blockers": [], "next_intent": None,
            "usage": {"tool_calls": 1, "minutes": 0.5, "tokens": 10},
        }, worker_id="w1", claim_token=claim["claim_token"])

        finding = adapter.record_finding(
            run_id="run-m", intent_id="int-1",
            idempotency_key="finding-key-0002",
            finding={
                "finding_id": "f-single",
                "title": "Unbacked negative control",
                "severity": "medium",
                "verification_method": "single obs",
                "evidence_ref": obs["evidence_ref"],
                "evidence_quote": '"refunded":true',
                "negative_control_ref": worker_neg["evidence_ref"],
                "proof_level": 3,
                "caller_privilege": "user",
                "upstream_verified": True,
                "stubbed_components": [],
            })
        assert finding["computed_proof_level"] == 2
        assert finding["upstream_verification_basis"] == "lasr_single_observation"
        assert finding["status"] == "held"
    finally:
        store.close()


def test_custom_user_agent_identify_headers_retry_and_operator_proxy(
    tmp_path, maya_lab, monkeypatch
):
    adapter, store, claim = _setup_adapter(tmp_path, ["127.0.0.1/api"])
    _ForwardProxy.hits = []
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), _ForwardProxy)
    pt = threading.Thread(target=proxy.serve_forever, daemon=True)
    pt.start()
    proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
    try:
        # #2: Caller User-Agent honored + X-LASR-Observation omitted cleanly.
        browser_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
        res = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/echo-headers",
            headers={"User-Agent": browser_ua},
            include_lasr_headers=False)
        body = json.loads(res["observation"]["body"])
        assert body["user_agent"] == browser_ua
        assert body["x_lasr"] == ""

        # Operator LASR_HARNESS_IDENTIFY_HEADERS applies program header cleanly.
        monkeypatch.setenv("LASR_HARNESS_IDENTIFY_HEADERS", "X-Bug-Bounty: researcher1")
        res2 = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/echo-headers",
            headers={"User-Agent": browser_ua})
        body2 = json.loads(res2["observation"]["body"])
        assert body2["x_bounty"] == "researcher1"
        assert body2["x_lasr"] == ""
        monkeypatch.delenv("LASR_HARNESS_IDENTIFY_HEADERS", raising=False)

        # #10: Bounded retry/backoff on 429 succeeds on attempt 2.
        flaky = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/flaky", retries=2)
        assert flaky["http_status"] == 200
        assert flaky["observation"]["retries_used"] == 1

        # #10: Operator proxy routes traffic cleanly and marks proxy_used=True.
        proxied = adapter.observe_http(
            run_id="run-m", intent_id="int-1", worker_id="w1",
            claim_token=claim["claim_token"],
            url=f"{maya_lab}/api/echo-headers",
            proxy_url=proxy_url)
        assert proxied["http_status"] == 200
        assert proxied["observation"]["proxy_used"] is True
        assert proxied["observation"]["response_headers"].get("X-Proxied-By") == "operator-proxy"
        assert _ForwardProxy.hits
    finally:
        proxy.shutdown()
        proxy.server_close()
        store.close()


def test_strict_port_pinning_and_scope_widening_blocked():
    # #9: https://pg.paymaya.com pins port 443, NEVER 8443/8080.
    scope = ["https://pg.paymaya.com"]
    assert url_within_scope(
        parse_strict_url("https://pg.paymaya.com/v1/pay"),
        scope, _parse_scope_entry, _normalize_scope_path)
    assert not url_within_scope(
        parse_strict_url("https://pg.paymaya.com:8443/v1/pay"),
        scope, _parse_scope_entry, _normalize_scope_path)
    assert not url_within_scope(
        parse_strict_url("https://pg.paymaya.com:8080/v1/pay"),
        scope, _parse_scope_entry, _normalize_scope_path)

    # Bare non-loopback host pins standard web ports (80/443).
    bare_scope = ["*.paymaya.com"]
    assert url_within_scope(
        parse_strict_url("https://api.paymaya.com/health"),
        bare_scope, _parse_scope_entry, _normalize_scope_path)
    assert not url_within_scope(
        parse_strict_url("https://api.paymaya.com:8443/health"),
        bare_scope, _parse_scope_entry, _normalize_scope_path)

    # Explicit port or :* widens explicitly.
    assert url_within_scope(
        parse_strict_url("https://pg.paymaya.com:8443/v1"),
        ["https://pg.paymaya.com:8443"],
        _parse_scope_entry, _normalize_scope_path)
    assert url_within_scope(
        parse_strict_url("https://pg.paymaya.com:8443/v1"),
        ["https://pg.paymaya.com:*"],
        _parse_scope_entry, _normalize_scope_path)

    # Intent scope cannot widen port-pinned run scope.
    assert not scope_entry_allowed(
        "https://pg.paymaya.com:8443/v1", ["https://pg.paymaya.com"])
    assert not scope_entry_allowed(
        "https://pg.paymaya.com:*/v1", ["https://pg.paymaya.com"])


def test_mcp_schemas_document_coverage_and_server_info_has_build(tmp_path, maya_lab):
    adapter, store, claim = _setup_adapter(tmp_path, ["127.0.0.1/api"])
    try:
        server = HarnessMCPServer(adapter)
        init = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
        })
        info = init["result"]["serverInfo"]
        assert info["name"] == "lasr-harness"
        assert info["lasr_version"]
        assert "git_commit" in info and "started_at" in info

        tools = {
            t["name"]: t["inputSchema"]
            for t in server.handle({
                "jsonrpc": "2.0", "id": 2, "method": "tools/list",
            })["result"]["tools"]
        }
        # #11: coverage_delta schema documents host, test_class enum, status enum.
        cov_item = tools["heartbeat"]["properties"]["coverage_delta"]["items"]
        assert set(cov_item["required"]) == {"host", "test_class"}
        assert "access_control" in cov_item["properties"]["test_class"]["enum"]

        # #11: observe_http does not require manual idempotency_key & supports POST.
        obs_schema = tools["observe_http"]
        assert "idempotency_key" not in obs_schema["required"]
        assert "POST" in obs_schema["properties"]["method"]["enum"]

        # Calling observe_http twice on same URL with different headers & no manual key works!
        r1 = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "observe_http", "arguments": {
                "run_id": "run-m", "intent_id": "int-1", "worker_id": "w1",
                "claim_token": claim["claim_token"],
                "url": f"{maya_lab}/api/echo-headers",
                "headers": {"User-Agent": "UA-1"},
            }},
        })["result"]["structuredContent"]
        r2 = server.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "observe_http", "arguments": {
                "run_id": "run-m", "intent_id": "int-1", "worker_id": "w1",
                "claim_token": claim["claim_token"],
                "url": f"{maya_lab}/api/echo-headers",
                "headers": {"User-Agent": "UA-2"},
            }},
        })["result"]["structuredContent"]
        assert r1["ok"] is True and r2["ok"] is True
        assert r1["idempotency_key"] != r2["idempotency_key"]
    finally:
        store.close()
