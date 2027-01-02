"""Batch fixes: lease auto-renew, bound-run token fill, get_evidence step
selector, usage_scope=run conversion, workflow default session, WAF
trigger classification, evidence harvest, OAuth URL warnings."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.store import EventStore


def _adapter_with_intent(tmp_path: Path, *, clock=None, lease_seconds=100):
    store = EventStore(tmp_path / "lasr.db")
    kwargs = {"clock": clock} if clock is not None else {}
    adapter = HarnessAdapter(store, **kwargs)
    adapter.create_run(run_id="run-1", target="https://lab.invalid",
                       scope=["https://lab.invalid"])
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": "run-1",
        "intent_id": "intent-1", "idempotency_key": "task-b3-1",
        "target": "https://lab.invalid", "scope": ["https://lab.invalid"],
        "objective": "batch3b checks", "constraints": [],
        "budget": {"tool_calls": 50, "minutes": 30, "tokens": 100000},
        "evidence_required": ["response"],
        "lease_seconds": lease_seconds,
    })
    claimed = adapter.claim(run_id="run-1", intent_id="intent-1",
                            worker_id="w1", idempotency_key="claim-b3-1")
    return store, adapter, claimed["claim_token"]


def test_lease_auto_extends_on_activity(tmp_path):
    now = [1000.0]
    store, adapter, token = _adapter_with_intent(
        tmp_path, clock=lambda: now[0], lease_seconds=100)
    try:
        resource = adapter._resource("run-1", "intent-1")
        lease = adapter.leases.assert_held(resource, token, now=now[0])
        assert lease["expires_at"] == 1100.0
        now[0] = 1080.0
        adapter.heartbeat(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=token, idempotency_key="heartbeat-b3-1",
            usage={"tool_calls": 1, "minutes": 0.5})
        lease2 = adapter.leases.assert_held(resource, token, now=now[0])
        assert lease2["expires_at"] == 1180.0
    finally:
        adapter.close()
        store.close()


def test_bound_run_mcp_fills_coordinator_token(tmp_path):
    store, adapter, _token = _adapter_with_intent(tmp_path)
    try:
        packet = {
            "schema_version": "0.1.0", "run_id": "run-1",
            "intent_id": "intent-2", "idempotency_key": "task-b3-2",
            "target": "https://lab.invalid", "scope": ["https://lab.invalid"],
            "objective": "second intent", "constraints": [],
            "budget": {"tool_calls": 10, "minutes": 5},
            "evidence_required": ["response"], "lease_seconds": 60,
        }
        bound = HarnessMCPServer(
            adapter, coordinator_token="secret-token",
            bound_run="run-1")
        reply = bound.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "add_intent", "arguments": {"packet": packet}}})
        assert reply.get("error") is None, reply
        assert reply["result"]["structuredContent"]["intent_id"] == "intent-2"

        unbound = HarnessMCPServer(adapter, coordinator_token="secret-token")
        reply2 = unbound.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "add_intent",
                       "arguments": {"packet": {**packet,
                                                  "intent_id": "intent-3",
                                                  "idempotency_key": "task-b3-3"}}}})
        assert reply2["result"]["structuredContent"]["error"] == "coordinator_auth"
    finally:
        adapter.close()
        store.close()


def test_get_evidence_step_selector(tmp_path):
    store, adapter, _token = _adapter_with_intent(tmp_path)
    try:
        blob = {"action": "run_flow", "results": [
            {"step": 0, "name": "login", "action": "fill", "ok": True},
            {"step": 1, "name": "pay", "action": "click", "ok": True},
        ]}
        sha = store.put_evidence(
            json.dumps(blob).encode(), "application/json",
            run_id="run-1", tool="browser")
        by_name = adapter.get_evidence(
            "run-1", f"sha256:{sha}", step_name="pay")
        assert by_name["selected_step"]["step_index"] == 1
        assert by_name["selected_step"]["steps_total"] == 2
        assert '"click"' in by_name["content_text"]
        by_index = adapter.get_evidence(
            "run-1", f"sha256:{sha}", step_index=0)
        assert by_index["selected_step"]["step_name"] == "login"
        with pytest.raises(Exception):
            adapter.get_evidence("run-1", f"sha256:{sha}", step_index=9)
    finally:
        adapter.close()
        store.close()


def test_usage_scope_run_converts_cumulative():
    adapter = object.__new__(HarnessAdapter)
    intent = {
        "attempt": 2,
        "usage_by_attempt": {
            "1": {"tool_calls": 60, "minutes": 5.0, "tokens": 100},
            "2": {"tool_calls": 10, "minutes": 1.0, "tokens": 50},
        },
    }
    resolved, _ = adapter._resolve_usage_input(
        intent, usage={"tool_calls": 75, "minutes": 7.0, "tokens": 180},
        usage_scope="run")
    assert resolved["tool_calls"] == 15
    assert resolved["minutes"] == 2.0
    assert resolved["tokens"] == 80


def test_workflow_default_session_applies_to_steps(monkeypatch):
    import lasr.workflow_verifier as wmod

    captured: dict = {}

    def fake_obs(**kwargs):
        captured.update(kwargs)
        return {"status": 200, "body": "ok", "body_sha256": "x",
                "session_id": kwargs.get("session_id"),
                "auth_fingerprints": {}, "request_url": kwargs.get("url")}

    class _Store:
        def get(self, run_id, sid):
            captured["store_sid"] = sid
            return ("jar", sid)

    monkeypatch.setattr(wmod, "perform_observation", fake_obs)
    report = wmod.run_workflow_check(
        steps=[{"name": "s1", "method": "GET",
                "url": "https://lab.invalid/account"}],
        default_session_id="browser-alice",
        session_store=_Store(), run_id="run-1",
        run_scope=["https://lab.invalid"],
        intent_scope=["https://lab.invalid"])
    assert captured["session_id"] == "browser-alice"
    assert captured["store_sid"] == "browser-alice"
    assert captured["cookie_jar"] == ("jar", "browser-alice")
    assert report["step_traces"][0]["session_id"] == "browser-alice"


def test_search_evidence_harvests_browser_fetch_blob(tmp_path):
    store, adapter, _token = _adapter_with_intent(tmp_path)
    try:
        sha = store.put_evidence(
            b'{"body":"Warszawa city guide"}', "application/json",
            run_id="run-1", tool="browser")
        store.append("browser.fetch", {
            "run_id": "run-1", "evidence_sha256": sha,
            "url": "https://lab.invalid/city", "method": "GET",
            "status": 200,
        })
        hits = adapter.search_evidence(run_id="run-1", query="Warszawa")
        assert hits["match_count"] >= 1
        assert hits["matches"][0]["url"] == "https://lab.invalid/city"
    finally:
        adapter.close()
        store.close()


def test_oauth_truncated_url_warnings():
    from lasr.auth_verifier import audit_oauth_authorize_url
    truncated = audit_oauth_authorize_url(
        "https://idp.example.test/authorize?client_id=abc&"
        "response_type=code&redirect_uri=https://app.test/cb&state=")
    assert truncated["url_warnings"]
    assert "truncated" in truncated["url_warnings"][0]
    clean = audit_oauth_authorize_url(
        "https://idp.example.test/authorize?client_id=abc&"
        "response_type=code&state=xyz123456789abc&"
        "code_challenge=abc&code_challenge_method=S256&"
        "redirect_uri=https://app.test/cb")
    assert clean["url_warnings"] == []


def _waf_lab():
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            has_lasr = any(k.lower().startswith("x-lasr")
                           for k in self.headers.keys())
            block = self.path.startswith("/always-block") or (
                self.path.startswith("/fp-block") and has_lasr)
            if block:
                payload = b"Attention Required! | Cloudflare challenge-platform"
                self.send_response(403)
                self.send_header("Server", "cloudflare")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            payload = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_waf_trigger_classifies_fingerprint_vs_payload():
    from lasr.harness import _normalize_scope_path, _parse_scope_entry
    from lasr.harness_observation import perform_observation
    from lasr.network_guard import NetworkGuard

    server = _waf_lab()
    try:
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        common = dict(
            headers={}, timeout=5.0, max_bytes=65536,
            run_scope=[base], intent_scope=[base],
            parse_scope_entry=_parse_scope_entry,
            normalize_scope_path=_normalize_scope_path,
            network_guard=NetworkGuard(allow_private=True),
            include_lasr_headers=True)
        fp = perform_observation(method="GET", url=f"{base}/fp-block", **common)
        assert fp.get("waf_blocked") is True
        assert fp.get("waf_trigger") == "fingerprint", fp.get("waf_diagnostic")
        always = perform_observation(
            method="GET", url=f"{base}/always-block", **common)
        assert always.get("waf_blocked") is True
        assert always.get("waf_trigger") == "payload_or_ip"
    finally:
        server.shutdown()
        server.server_close()


def test_submit_result_nested_lock_no_deadlock(tmp_path):
    """Regression: lease auto-renew inside _assert_claim re-entered
    _advisory_lock while submit_result held resource_lock, self-
    deadlocking on a second flock fd (observed live: MCP process at
    0% CPU in flock(LOCK_EX) forever). Runs in a thread with a join
    timeout so a regression fails fast instead of hanging the suite.
    """
    import threading as _threading
    store, adapter, token = _adapter_with_intent(tmp_path)
    box: dict = {}

    def _run() -> None:
        try:
            box["result"] = adapter.submit_result(
                {
                    "schema_version": "0.1.0",
                    "run_id": "run-1",
                    "intent_id": "intent-1",
                    "idempotency_key": "submit-deadlock-check-1",
                    "status": "held",
                    "summary": "deadlock regression probe",
                    "evidence_refs": [],
                    "negative_control_ref": None,
                    "coverage_delta": [],
                    "blockers": ["probe"],
                    "next_intent": None,
                    "usage": {"tool_calls": 1, "minutes": 0.1},
                },
                worker_id="w1",
                claim_token=token,
            )
        except BaseException as exc:  # surfaced via box
            box["error"] = exc

    try:
        worker = _threading.Thread(target=_run, daemon=True)
        worker.start()
        worker.join(timeout=20)
        assert not worker.is_alive(), "submit_result deadlocked on nested lock"
        assert "error" not in box, box.get("error")
        assert box["result"]["status"] == "held"
    finally:
        adapter.close()
        store.close()


def test_observe_http_inherits_session_transport(tmp_path, monkeypatch):
    store, adapter, token = _adapter_with_intent(tmp_path)
    captured: dict = {}

    def fake_perform(**kwargs):
        captured.update(kwargs)
        body = "lab-ok"
        return {
            "method": kwargs["method"], "final_method": kwargs["method"],
            "request_url": kwargs["url"], "final_url": kwargs["url"],
            "request_headers": {}, "status": 200,
            "response_headers": {"Content-Type": "text/plain"},
            "content_type": "text/plain",
            "body": body, "body_base64": None,
            "body_sha256": "ab" * 32, "body_byte_length": len(body),
            "truncated": False, "redirect_chain": [],
            "retries_used": 0, "proxy_used": bool(kwargs.get("proxy_url")),
            "auth_fingerprints": {}, "elapsed_ms": 1,
            **({"tls_impersonate": kwargs["tls_impersonate"]}
               if kwargs.get("tls_impersonate") else {}),
        }

    monkeypatch.setattr("lasr.harness.perform_observation", fake_perform)
    try:
        pstore = adapter._session_profile_store("run-1")
        pstore.save_profile(
            "browser", headers={}, cookies=[],
            transport={"tls_impersonate": "chrome",
                       "user_agent": "Mozilla/5.0 Chrome/131.0.0.0",
                       "proxy_url": "http://127.0.0.1:9"})
        result = adapter.observe_http(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=token, url="https://lab.invalid/x", method="GET",
            session_id="browser", timeout=10.0,
            idempotency_key="obs-transport-inherit-1")
        assert captured["tls_impersonate"] == "chrome"
        assert captured["proxy_url"] == "http://127.0.0.1:9"
        assert result["tls_impersonate"] == "chrome"
        # Explicit caller values still win over the stored transport.
        captured.clear()
        adapter.observe_http(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=token, url="https://lab.invalid/x", method="GET",
            session_id="browser", tls_impersonate="firefox",
            timeout=10.0, idempotency_key="obs-transport-explicit-1")
        assert captured["tls_impersonate"] == "firefox"
    finally:
        adapter.close()
        store.close()


def test_finding_policy_injection_requires_marker_execution(tmp_path):
    from lasr.finding_policy import validate_finding_controls
    from lasr.store import EventStore
    base = {
        "title": "Stored XSS in profile name", "category": "xss",
        "caller_privilege": "unprivileged", "upstream_verified": True,
        "stubbed_components": [], "negative_control_sha256": "neg000",
        "evidence_sha256": "ev0000",
    }
    reasons = validate_finding_controls(dict(base))
    assert any("benign-marker" in r for r in reasons)
    sink_only = {**base,
                 "evidence_quote": "innerHTML sink present in main bundle"}
    assert any("benign-marker" in r
               for r in validate_finding_controls(sink_only))
    proven = {**base,
              "evidence_quote": "lasr0123abcd reflected and executed in "
                                "DOM dialog on profile page"}
    # Model-authored lists/markers do not become proof by describing execution.
    assert any("benign-marker" in r
               for r in validate_finding_controls(proven))

    store = EventStore(tmp_path / "marker-evidence.db")
    try:
        evidence = store.put_evidence(
            b'{"observation":"browser_dom","marker":"lasr0123abcd",'
            b'"executed":true}')
        negative = store.put_evidence(
            b'{"observation":"browser_dom","marker":"lasr0123abcd",'
            b'"executed":false}')
        with_capture = {
            **proven, "evidence_sha256": evidence,
            "negative_control_sha256": negative,
        }
        assert validate_finding_controls(with_capture, store) == []
    finally:
        store.close()
