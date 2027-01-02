from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr import harness_observation as obs
from lasr.harness import HarnessAdapter, _normalize_scope_path, _parse_scope_entry
from lasr.harness_observation import perform_observation
from lasr.harness_mcp import TOOLS
from lasr.network_guard import NetworkGuard
from lasr.pacing import (
    MAX_REQUEST_JITTER_MS,
    draw_request_jitter_s,
    resolve_request_jitter_ms,
)
from lasr.store import EventStore


class LoopbackEcho:
    def __init__(self):
        self.events = []
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                fixture.events.append("request")
                payload = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def observe(url, **kwargs):
    return perform_observation(
        method="GET", url=url, headers={}, timeout=5.0,
        max_bytes=4096, run_scope=[url], intent_scope=[url],
        parse_scope_entry=_parse_scope_entry,
        normalize_scope_path=_normalize_scope_path,
        network_guard=NetworkGuard(allow_private=True), **kwargs)


def test_jitter_precedes_http_and_is_separate_from_latency(monkeypatch):
    server = LoopbackEcho()
    events = server.events
    clock = [0.0]
    with server as url:
        def pause(seconds):
            clock[0] += seconds
            events.append(("sleep", seconds))

        monkeypatch.setattr(obs.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(obs.time, "sleep", pause)
        monkeypatch.setattr("lasr.pacing.random.uniform", lambda low, high: high)
        result = observe(url, request_jitter_ms=125)
        assert result["status"] == 200
        assert events == [("sleep", pytest.approx(0.125)), "request"]
        assert result["pacing_ms"] == 125.0
        assert result["total_elapsed_ms"] - result["elapsed_ms"] == pytest.approx(
            result["pacing_ms"], abs=1)
        assert result["request_jitter_ms"] == 125.0


def test_explicit_zero_disables_environment_jitter(monkeypatch):
    monkeypatch.setenv("LASR_REQUEST_JITTER_MS", "125")
    with LoopbackEcho() as url:
        monkeypatch.setattr(obs.time, "sleep", lambda _: pytest.fail("unexpected pause"))
        monkeypatch.setattr("lasr.pacing.random.uniform",
                            lambda *_args: pytest.fail("unexpected sample"))
        result = observe(url, request_jitter_ms=0)
    assert result["status"] == 200
    assert "pacing_ms" not in result


@pytest.mark.parametrize(
    "value",
    [True, False, -1, float("nan"), float("inf"), float("-inf"), 2001, "invalid"],
)
def test_invalid_jitter_is_rejected_before_transport(value):
    with pytest.raises(obs.ObservationError, match="request_jitter_ms"):
        observe("https://localhost/no-request", request_jitter_ms=value)


def test_retry_after_is_not_reduced_and_retry_jitter_is_bounded():
    delay, jitter = obs._retry_delay_with_jitter(
        0, "2.0", 2.0, request_jitter_ms=100,
        uniform=lambda low, high: high)
    assert delay == pytest.approx(1.95)
    assert jitter == 0.0

    delay, jitter = obs._retry_delay_with_jitter(
        0, None, 1.0, request_jitter_ms=100,
        uniform=lambda low, high: high)
    assert delay == pytest.approx(0.35)
    assert jitter == pytest.approx(0.1)


def test_scope_rejection_does_not_wait(monkeypatch):
    monkeypatch.setattr("lasr.pacing.random.uniform", lambda low, high: high)
    monkeypatch.setattr(
        obs.time, "sleep", lambda _: pytest.fail("waited for denied scope"))
    with pytest.raises(obs.ObservationScopeError):
        perform_observation(
            method="GET", url="https://example.invalid/", headers={},
            timeout=5.0, max_bytes=4096,
            run_scope=["https://localhost/allowed"],
            intent_scope=["https://localhost/allowed"],
            parse_scope_entry=_parse_scope_entry,
            normalize_scope_path=_normalize_scope_path,
            network_guard=NetworkGuard(allow_private=True),
            retries=0, request_jitter_ms=1)


def test_jitter_configuration_and_mcp_schema(monkeypatch):
    monkeypatch.delenv("LASR_REQUEST_JITTER_MS", raising=False)
    assert resolve_request_jitter_ms() == 0.0
    assert resolve_request_jitter_ms(12.5) == 12.5
    assert resolve_request_jitter_ms() == 0.0
    monkeypatch.setenv("LASR_REQUEST_JITTER_MS", "31.25")
    assert resolve_request_jitter_ms() == 31.25
    seen = []
    seconds = draw_request_jitter_s(
        50, uniform=lambda low, high: seen.append((low, high)) or high)
    assert seconds == pytest.approx(0.050)
    assert seen == [(0.0, 0.050)]
    assert draw_request_jitter_s(MAX_REQUEST_JITTER_MS,
                                 uniform=lambda low, high: low) == 0.0

    schema = next(tool for tool in TOOLS if tool["name"] == "observe_http")
    requested = schema["inputSchema"]["properties"]["request_jitter_ms"]
    assert requested["minimum"] == 0
    assert requested["maximum"] == MAX_REQUEST_JITTER_MS


def test_adapter_records_pacing_and_separates_replay_configuration(tmp_path):
    adapter = HarnessAdapter(EventStore(tmp_path / "jitter.db"))
    try:
        packet = HarnessAdapter._example_task_packet("jitter-flow")
        packet.update({"intent_id": "jitter-intent", "idempotency_key": "jitter-intent-key"})
        with LoopbackEcho() as origin:
            packet["target"] = origin
            packet["scope"] = [origin]
            adapter.create_run(run_id="jitter-flow", target=origin, scope=packet["scope"])
            adapter.add_intent(packet)
            claim = adapter.claim(
                run_id="jitter-flow", intent_id="jitter-intent",
                worker_id="verifier", idempotency_key="jitter-claim")
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(obs.time, "sleep", lambda _seconds: None)
                mp.setattr("lasr.pacing.random.uniform", lambda _low, high: high)
                first = adapter.observe_http(
                    run_id="jitter-flow", intent_id="jitter-intent",
                    worker_id="verifier", claim_token=claim["claim_token"],
                    url=origin, idempotency_key="jitter-http",
                    request_jitter_ms=125)
            evidence_ref = first.get("sha256") or first["evidence_ref"].split(":", 1)[1]
            stored = json.loads(adapter.store.get_evidence(evidence_ref))
            assert stored["status"] == 200
            assert stored["pacing_ms"] > 0
            assert stored["total_elapsed_ms"] >= stored["elapsed_ms"]
            with pytest.raises(Exception, match="different observation payload"):
                adapter.observe_http(
                    run_id="jitter-flow", intent_id="jitter-intent",
                    worker_id="verifier", claim_token=claim["claim_token"],
                    url=origin, idempotency_key="jitter-http",
                    request_jitter_ms=0)
    finally:
        adapter.close()
