"""v0.87 hardening regression tests: session UA replay, Host override,
header allowlist, single-mode source, result validation, OOB callback sink."""
from __future__ import annotations

import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.harness import HarnessAdapter, HarnessError
from lasr.harness_mcp import TOOLS
from lasr.harness_observation import redact_headers, validate_headers
from lasr.oob_server import OOBServer
from lasr.sessions import capture_interactive_session
from lasr.store import EventStore
from lasr.verifier_modes import VERIFIER_MODES, VERIFIER_TECHNIQUES


class _EchoHandler(BaseHTTPRequestHandler):
    hits: list[dict[str, str]] = []

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        type(self).hits.append({
            "ua": self.headers.get("User-Agent", ""),
            "host": self.headers.get("Host", ""),
        })
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def lab():
    _EchoHandler.hits = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _adapter(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(run_id="run-1", target="127.0.0.1",
                       scope=["127.0.0.1/objects"])
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": "run-1",
        "intent_id": "intent-1", "idempotency_key": "task-intent-1-key",
        "target": "127.0.0.1", "scope": ["127.0.0.1/objects"],
        "objective": "hardening regression", "constraints": ["local lab only"],
        "budget": {"tool_calls": 20, "minutes": 5, "tokens": 1000},
        "evidence_required": ["response"], "lease_seconds": 60,
    })
    claim = adapter.claim(run_id="run-1", intent_id="intent-1",
                          worker_id="worker-1",
                          idempotency_key="claim-intent-1-worker-1")
    return adapter, store, claim


def test_host_header_forbidden_by_default_allowed_with_flag():
    with pytest.raises(Exception):
        validate_headers({"Host": "evil.example"})
    ok = validate_headers({"Host": "internal.example"},
                          allow_host_override=True)
    assert ok["Host"] == "internal.example"
    # Other forbidden headers stay forbidden even with the flag
    with pytest.raises(Exception):
        validate_headers({"Host": "x", "Content-Length": "5"},
                         allow_host_override=True)


def test_security_headers_are_not_redacted():
    out = redact_headers({
        "Www-Authenticate": 'Bearer realm="api"',
        "Server": "awselb/2.0",
        "X-Request-Id": "abc-123",
        "cf-ray": "abc-xyz",
        "Mcp-Session-Id": "sess-1",
        "Authorization": "Bearer secret-token",
    })
    assert out["Www-Authenticate"] == 'Bearer realm="api"'
    assert out["Server"] == "awselb/2.0"
    assert out["X-Request-Id"] == "abc-123"
    assert out["cf-ray"] == "abc-xyz"
    assert out["Mcp-Session-Id"] == "sess-1"
    assert out["Authorization"] == "[REDACTED]"


def test_session_ua_replayed_on_observe_http(tmp_path, lab):
    adapter, store, claim = _adapter(tmp_path)
    adapter.import_session(
        run_id="run-1", session_id="mac1",
        storage_state={
            "cookies": [{"name": "s", "value": "x", "domain": "127.0.0.1",
                         "path": "/"}],
            "origins": [],
        },
        user_agent="TestUA/1.0 (X11; Linux x86_64)",
    )
    out = adapter.observe_http(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=claim["claim_token"], url=f"{lab}/objects/1",
        session_id="mac1", idempotency_key="ua-replay-1")
    assert out["http_status"] == 200
    assert _EchoHandler.hits[-1]["ua"] == "TestUA/1.0 (X11; Linux x86_64)"


def test_explicit_ua_wins_over_session(tmp_path, lab):
    adapter, store, claim = _adapter(tmp_path)
    adapter.import_session(
        run_id="run-1", session_id="mac2",
        storage_state={
            "cookies": [{"name": "s", "value": "x", "domain": "127.0.0.1",
                         "path": "/"}],
            "origins": [],
        },
        user_agent="TestUA/1.0")
    adapter.observe_http(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=claim["claim_token"], url=f"{lab}/objects/2",
        session_id="mac2", headers={"User-Agent": "Explicit/9.9"},
        idempotency_key="ua-replay-2")
    assert _EchoHandler.hits[-1]["ua"] == "Explicit/9.9"


def test_complete_intent_aggregates_missing_fields(tmp_path):
    adapter = HarnessAdapter(EventStore(tmp_path / "lasr.db"))
    with pytest.raises(HarnessError) as exc:
        adapter.complete_intent({}, worker_id="w", claim_token="t")
    msg = str(exc.value)
    assert "idempotency_key" in msg and "run_id" in msg and "intent_id" in msg


@pytest.mark.parametrize("status", ["done", "informational"])
def test_new_result_statuses_accepted(tmp_path, status):
    adapter, store, claim = _adapter(tmp_path)
    result = adapter.complete_intent({
        "schema_version": "0.1.0", "run_id": "run-1",
        "intent_id": "intent-1", "idempotency_key": f"res-{status}",
        "status": status, "summary": "hardening status regression",
    }, worker_id="worker-1", claim_token=claim["claim_token"])
    assert result["status"] == status


def test_single_source_verifier_mode_list():
    assert "h2_desync" in VERIFIER_MODES
    assert "h2_te" in VERIFIER_TECHNIQUES
    tool = next(t for t in TOOLS if t["name"] == "exploit_verify")
    assert tool["inputSchema"]["properties"]["mode"]["enum"] == list(VERIFIER_MODES)


def test_oob_callback_sink_records_hit():
    with OOBServer(port=0) as sink:
        req = urllib.request.Request(sink.url + "?probe=1",
                                     headers={"X-Test": "yes"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
        event = sink.wait_for_hit(timeout=3)
        assert event is not None
        assert "[REDACTED]" in event["path"]
        assert sink.token not in event["path"]
        assert event["method"] == "GET"
        assert event["headers"].get("X-Test") == "yes"
        # auth headers must never be logged
        assert "Authorization" not in event["headers"]


def test_capture_reports_user_agent():
    def fake_capture(url, **kwargs):
        return {"cookies": [], "origins": [], "lasr_user_agent": "FakeUA/2.0"}
    out = capture_interactive_session(
        url="https://example.com/login", session_id="test",
        capture_fn=fake_capture, non_interactive=True)
    assert out["user_agent"] == "FakeUA/2.0"
    assert out["cookie_count"] == 0
