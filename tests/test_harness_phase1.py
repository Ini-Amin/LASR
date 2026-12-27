"""Phase 1 harness tests: HTTP observation evidence and MCP surface."""
from __future__ import annotations

import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.harness import (HarnessAdapter, HarnessConflict, HarnessError,
                          HarnessScopeError)
from lasr.harness_mcp import HarnessMCPServer
from lasr.output import parse_frame
from lasr.store import EventStore


class LabHandler(BaseHTTPRequestHandler):
    hits: list[str] = []

    def log_message(self, *args):  # noqa: ANN002
        pass

    def _send(self, status: int, body: bytes,
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        type(self).hits.append(self.path)
        path = self.path.split("?", 1)[0]
        if path == "/objects/2":
            assert self.headers.get("X-LASR-Observation") == \
                "harness-http-observation"
            self._send(200, b'{"owner":"bob","secret":"bob-note"}',
                       {"Content-Type": "application/json",
                        "Set-Cookie": "session=do-not-store"})
        elif path == "/objects/1":
            self._send(403, b'{"error":"owner check denied"}',
                       {"Content-Type": "application/json"})
        elif path == "/objects/redirect-out":
            self._send(302, b"", {"Location": "http://127.0.0.1:9/objects/2"})
        elif path == "/objects/redirect-in":
            self._send(302, b"", {"Location": "/objects/2"})
        elif path == "/objects/large":
            self._send(200, b"x" * 5000, {"Content-Type": "text/plain"})
        elif path == "/objects/slow":
            time.sleep(1.0)
            self._send(200, b"slow")
        else:
            self._send(404, b"not found")


@pytest.fixture()
def lab():
    LabHandler.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def make_adapter(tmp_path, lab_url: str):
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(run_id="run-1", target="127.0.0.1",
                       scope=["127.0.0.1/objects"])
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": "run-1",
        "intent_id": "intent-1", "idempotency_key": "task-intent-1-key",
        "target": "127.0.0.1", "scope": ["127.0.0.1/objects"],
        "objective": "Check synthetic owner access control",
        "constraints": ["local lab only"],
        "budget": {"tool_calls": 10, "minutes": 10, "tokens": 1000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 60,
    })
    claim = adapter.claim(run_id="run-1", intent_id="intent-1",
                          worker_id="worker-1",
                          idempotency_key="claim-intent-1-worker-1")
    return adapter, store, claim


def observe(adapter, claim, url, key, **kwargs):
    return adapter.observe_http(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=claim["claim_token"], url=url,
        idempotency_key=key, **kwargs)


def test_observation_confirms_finding_with_negative_control(tmp_path, lab):
    adapter, store, claim = make_adapter(tmp_path, lab)
    try:
        response = observe(
            adapter, claim, f"{lab}/objects/2?token=do-not-store",
            "observe-response-1",
            headers={"Authorization": "Bearer do-not-store"})
        assert response["http_status"] == 200
        assert response["tool"] == "harness_http_observation"
        stored = store.get_evidence(response["sha256"]).decode()
        assert "bob-note" in stored
        assert "do-not-store" not in stored
        assert store.evidence_provenance(response["sha256"])[0]["tool"] == \
            "harness_http_observation"
        # Idempotent replay does not hit the lab again.
        hits_before = len(LabHandler.hits)
        replay = observe(
            adapter, claim, f"{lab}/objects/2?token=do-not-store",
            "observe-response-1",
            headers={"Authorization": "Bearer do-not-store"})
        assert replay["idempotent_replay"] is True
        assert len(LabHandler.hits) == hits_before

        negative = observe(adapter, claim, f"{lab}/objects/1",
                           "observe-negative-1", kind="negative_control")
        assert negative["http_status"] == 403
        outcome = adapter.submit_result({
            "schema_version": "0.1.0", "run_id": "run-1",
            "intent_id": "intent-1",
            "idempotency_key": "result-intent-1-key",
            "status": "confirmed", "summary": "owner bypass observed",
            "evidence_refs": [response["evidence_ref"]],
            "negative_control_ref": negative["evidence_ref"],
            "coverage_delta": [{
                "host": "127.0.0.1", "method": "GET",
                "path": "/objects/2", "test_class": "access_control",
                "status": "finding"}],
            "blockers": [], "next_intent": None,
            "usage": {"tool_calls": 2, "minutes": 1, "tokens": 100},
        }, worker_id="worker-1", claim_token=claim["claim_token"])
        assert outcome["status"] == "confirmed"
        finding = adapter.record_finding(
            run_id="run-1", intent_id="intent-1",
            idempotency_key="finding-intent-1",
            finding={
                "finding_id": "finding-1", "title": "Owner bypass",
                "severity": "medium", "description": "synthetic lab",
                "verification_method": "LASR HTTP observation",
                "evidence_ref": response["evidence_ref"],
                "evidence_quote": "bob-note", "proof_level": 3,
                "caller_privilege": "user", "upstream_verified": True,
                "stubbed_components": [],
                "negative_control_ref": negative["evidence_ref"],
            })
        assert finding["status"] == "confirmed"
        assert finding["proof_event_id"]
        status = adapter.status("run-1")
        assert claim["claim_token"] not in json.dumps(status)
        assert status["findings"][0]["status"] == "confirmed"
    finally:
        store.close()


def test_observation_scope_redirect_size_and_timeout(tmp_path, lab):
    adapter, store, claim = make_adapter(tmp_path, lab)
    try:
        with pytest.raises(HarnessScopeError):
            observe(adapter, claim, f"{lab}/admin", "observe-outside-path")
        with pytest.raises(HarnessScopeError):
            observe(adapter, claim, "http://example.invalid/objects/2",
                    "observe-outside-host")
        with pytest.raises(HarnessScopeError):
            observe(adapter, claim,
                    "http://user:pass@127.0.0.1/objects/2",
                    "observe-userinfo")
        with pytest.raises(HarnessScopeError):
            observe(adapter, claim, "file:///etc/passwd",
                    "observe-file-scheme")
        with pytest.raises(HarnessScopeError, match="redirect leaves"):
            observe(adapter, claim, f"{lab}/objects/redirect-out",
                    "observe-redirect-out")
        redirected = observe(adapter, claim, f"{lab}/objects/redirect-in",
                             "observe-redirect-in")
        assert redirected["http_status"] == 200
        assert redirected["observation"]["redirect_chain"]
        large = observe(adapter, claim, f"{lab}/objects/large",
                        "observe-large-1", max_bytes=128)
        assert large["truncated"] is True
        assert large["observation"]["body_byte_length"] == 128
        with pytest.raises(HarnessError, match="timed out|request failed"):
            observe(adapter, claim, f"{lab}/objects/slow",
                    "observe-slow-1", timeout=0.2)
        with pytest.raises(HarnessError, match="method must be one of"):
            observe(adapter, claim, f"{lab}/objects/2",
                    "observe-trace-1", method="TRACE")
    finally:
        store.close()


def test_mcp_initialize_list_call_and_errors(tmp_path, lab):
    adapter, store, claim = make_adapter(tmp_path, lab)
    try:
        server = HarnessMCPServer(adapter)
        init = server.handle({"jsonrpc": "2.0", "id": 1,
                              "method": "initialize",
                              "params": {"protocolVersion": "2024-11-05"}})
        assert init["result"]["serverInfo"]["name"] == "lasr-harness"
        tools = server.handle({"jsonrpc": "2.0", "id": 2,
                               "method": "tools/list"})
        names = {tool["name"] for tool in tools["result"]["tools"]}
        assert {"create_run", "add_intent", "claim", "heartbeat",
                "record_evidence", "observe_http", "submit_result",
                "reopen", "record_finding", "status",
                "coverage"} <= names
        observed = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "observe_http", "arguments": {
                "run_id": "run-1", "intent_id": "intent-1",
                "worker_id": "worker-1",
                "claim_token": claim["claim_token"],
                "url": f"{lab}/objects/2",
                "idempotency_key": "mcp-observe-1"}}})
        payload = observed["result"]["structuredContent"]
        assert payload["ok"] is True
        assert payload["http_status"] == 200
        status = server.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "status",
                       "arguments": {"run_id": "run-1"}}})
        assert claim["claim_token"] not in json.dumps(status)
        error = server.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "observe_http", "arguments": {
                "run_id": "run-1", "intent_id": "intent-1",
                "worker_id": "worker-1",
                "claim_token": claim["claim_token"],
                "url": f"{lab}/admin",
                "idempotency_key": "mcp-observe-out"}}})
        assert error["result"]["isError"] is True
        assert error["result"]["structuredContent"]["error"] == "scope"
        unknown = server.handle({"jsonrpc": "2.0", "id": 6,
                                 "method": "nope"})
        assert unknown["error"]["code"] == -32601
        # Stdio framing: one JSON-RPC message per line.
        stdin = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"})
            + "\n")
        stdout = io.StringIO()
        server.serve(stdin, stdout)
        assert json.loads(stdout.getvalue())["id"] == 7
    finally:
        store.close()


def test_mcp_observe_http_text_is_nonce_framed(tmp_path, lab):
    adapter, store, claim = make_adapter(tmp_path, lab)
    try:
        server = HarnessMCPServer(adapter)
        observed = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "observe_http", "arguments": {
                "run_id": "run-1", "intent_id": "intent-1",
                "worker_id": "worker-1",
                "claim_token": claim["claim_token"],
                "url": f"{lab}/objects/2",
                "idempotency_key": "mcp-observe-frame-1"}}})
        text = observed["result"]["content"][0]["text"]
        parsed = parse_frame(text)
        assert parsed is not None
        assert parsed["tool"] == "harness_observe_http"
        assert json.loads(parsed["inner"]) == \
            observed["result"]["structuredContent"]
        assert "bob-note" in parsed["inner"]
    finally:
        store.close()


def test_submit_result_fences_atomically_under_takeover(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "lasr.db")
    try:
        now = [1000.0]
        adapter = HarnessAdapter(store, clock=lambda: now[0])
        adapter.create_run(run_id="run-1", target="127.0.0.1",
                           scope=["127.0.0.1/objects"])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "run-1",
            "intent_id": "intent-1", "idempotency_key": "task-key-0001",
            "target": "127.0.0.1", "scope": ["127.0.0.1/objects"],
            "objective": "check", "constraints": [],
            "budget": {"tool_calls": 5, "minutes": 5, "tokens": 100},
            "evidence_required": ["response", "negative_control"],
            "lease_seconds": 60,
        })
        claim = adapter.claim(run_id="run-1", intent_id="intent-1",
                              worker_id="worker-1",
                              idempotency_key="claim-worker-1",
                              lease_seconds=60)
        in_append = threading.Event()
        release = threading.Event()
        original_append = store.append

        def blocking_append(event_type, payload, *args, **kwargs):
            if event_type == "harness.intent_result":
                in_append.set()
                release.wait(5.0)
            return original_append(event_type, payload, *args, **kwargs)

        monkeypatch.setattr(store, "append", blocking_append)
        result_box = {}

        def submit():
            try:
                result_box["result"] = adapter.submit_result({
                    "schema_version": "0.1.0", "run_id": "run-1",
                    "intent_id": "intent-1",
                    "idempotency_key": "result-worker-1",
                    "status": "rejected", "summary": "worker-1 result",
                    "evidence_refs": [], "negative_control_ref": None,
                    "coverage_delta": [], "blockers": [],
                    "next_intent": None,
                    "usage": {"tool_calls": 1, "minutes": 1, "tokens": 10},
                }, worker_id="worker-1",
                    claim_token=claim["claim_token"])
            except BaseException as exc:  # noqa: BLE001
                result_box["error"] = exc

        submit_thread = threading.Thread(target=submit)
        submit_thread.start()
        assert in_append.wait(5.0)
        # Lease expires while the result commit is in progress.
        now[0] = 1061.0
        takeover = {}
        takeover_thread = threading.Thread(target=lambda: takeover.setdefault(
            "outcome", _try_claim(adapter)))
        takeover_thread.start()
        takeover_thread.join(0.4)
        # The takeover must wait for the locked commit, not interleave.
        assert takeover_thread.is_alive()
        release.set()
        submit_thread.join(5.0)
        takeover_thread.join(5.0)
        assert result_box["result"]["status"] == "rejected"
        assert isinstance(takeover["outcome"], HarnessConflict)
        claimed = [event for event in store.events_by_type(
            "harness.intent_claimed")]
        assert len(claimed) == 1
        status = adapter.status("run-1")
        assert status["intents"][0]["result"]["summary"] == "worker-1 result"
    finally:
        store.close()


def _try_claim(adapter):
    try:
        adapter.claim(run_id="run-1", intent_id="intent-1",
                      worker_id="worker-2",
                      idempotency_key="claim-worker-2",
                      lease_seconds=60)
    except BaseException as exc:  # noqa: BLE001
        return exc
    return None
