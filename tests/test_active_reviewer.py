"""Hermetic tests for active reviewer controls, negative control, and replay."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.llm import ScriptedProvider, text_response
from lasr.reviewer import FalsificationReviewer
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self, body: bytes = b'{"ok": true}'):
        self.body = body
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                payload = lab.body
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _tools(tmp_path, target="http://127.0.0.1:9"):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="active", workspace=tmp_path / "ws",
                         scope=HuntScope.build(target))
    return tools, store


def _controls(store, *, evidence: bytes = b"admin panel",
              baseline: bytes = b"login page"):
    digest = store.put_evidence(evidence, "text/plain", run_id="active",
                                tool="http_request", tool_call_id="c1")
    negative = store.put_evidence(baseline, "text/plain", run_id="active",
                                  tool="http_request", tool_call_id="c2")
    return digest, negative


def _finding_args(digest, negative, **extra):
    args = {
        "title": "Admin panel exposed",
        "severity": "high",
        "verified": True,
        "evidence": "admin panel",
        "verification_method": "replayed request",
        "evidence_sha256": digest,
        "evidence_quote": "admin panel",
        "caller_privilege": "user",
        "upstream_verified": True,
        "stubbed_components": [],
        "negative_control_sha256": negative,
    }
    args.update(extra)
    return args


def _review_json(reviews):
    return text_response(json.dumps({"reviews": reviews}))


def test_record_finding_requires_controls_for_confirmed(tmp_path):
    tools, store = _tools(tmp_path)
    digest, negative = _controls(store)
    base = _finding_args(digest, negative)
    for field in ("caller_privilege", "upstream_verified",
                  "stubbed_components", "negative_control_sha256"):
        base.pop(field)
    held = tools.execute("record_finding", base, {"role": "worker"})
    assert held["status"] == "held"
    reason = tools.held_findings[0]["held_reason"]
    assert "caller_privilege" in reason
    assert "upstream_verified" in reason
    assert "negative_control_sha256" in reason

    confirmed = tools.execute("record_finding",
                              _finding_args(digest, negative,
                                            title="Admin panel exposed 2"),
                              {"role": "worker"})
    assert confirmed["status"] == "confirmed", confirmed
    finding = tools.findings[0]
    assert finding["caller_privilege"] == "user"
    assert finding["upstream_verified"] is True
    assert finding["stubbed_components"] == []
    assert finding["negative_control_sha256"] == negative
    store.close()


def test_record_finding_holds_stub_shortcut_and_bad_negative_control(tmp_path):
    tools, store = _tools(tmp_path)
    digest, negative = _controls(store)
    cases = [
        ("stub", {"stubbed_components": ["parser"]}, "stubbed"),
        ("root", {"caller_privilege": "root"}, "root"),
        ("cdp", {"caller_privilege": "cdp"}, "cdp"),
        ("same", {"negative_control_sha256": digest}, "differ"),
        ("missing", {"negative_control_sha256": "0" * 64}, "does not exist"),
        ("upstream", {"upstream_verified": False}, "upstream_verified"),
    ]
    for title, extra, needle in cases:
        result = tools.execute(
            "record_finding",
            _finding_args(digest, negative, title=f"Case {title}", **extra),
            {"role": "worker"})
        assert result["status"] == "held", (title, result)
        held = next(f for f in tools.held_findings
                    if f["title"] == f"Case {title}")
        assert needle in held["held_reason"], (title, held["held_reason"])
    store.close()


def test_active_reviewer_deterministic_precheck_downgrades_without_llm(tmp_path):
    tools, store = _tools(tmp_path)
    digest, _ = _controls(store)
    finding = {
        "id": "f1", "title": "Uncontrolled claim", "severity": "high",
        "status": "confirmed", "evidence": "admin panel",
        "verification_method": "replayed", "verified": True,
        "evidence_sha256": digest, "evidence_quote": "admin panel",
    }
    tools.findings.append(finding)
    provider = ScriptedProvider(responses=[], model="reviewer-model")
    reviewer = FalsificationReviewer(provider, store, run_id="active",
                                     tools=tools)
    result = reviewer.review_and_apply(tools)
    assert result["counts"] == {"uphold": 0, "downgrade_held": 1, "reject": 0}
    assert provider.calls == []
    assert tools.findings == []
    held = tools.held_findings[0]
    assert held["status"] == "held"
    assert held["reviewer_deterministic"] is True
    assert "caller_privilege" in held["held_reason"]
    events = [e for e in store.list_events(limit=200)
              if e.event_type == "finding.reviewed"]
    assert events and events[0].payload["deterministic"] is True
    store.close()


def test_active_reviewer_replays_request_and_upholds_on_match(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, target=lab.base)
        baseline = store.put_evidence(b"baseline", "text/plain",
                                      run_id="active", tool="http_request",
                                      tool_call_id="c-base")
        response = tools.execute("http_request", {"method": "GET",
                                                  "url": lab.base + "/"},
                                 {"role": "worker", "intent_id": "i1"})
        digest = response["evidence_sha256"]
        recorded = tools.execute("record_finding", {
            "title": "Root issue", "severity": "medium", "verified": True,
            "evidence": '{"ok": true}', "verification_method": "replay",
            "evidence_sha256": digest, "evidence_quote": '"ok": true',
            "caller_privilege": "anonymous", "upstream_verified": True,
            "stubbed_components": [], "negative_control_sha256": baseline,
            "replay_request": {"method": "GET", "url": lab.base + "/"},
        }, {"role": "worker", "intent_id": "i1"})
        assert recorded["status"] == "confirmed", recorded
        provider = ScriptedProvider(responses=[_review_json([{
            "finding_id": recorded["id"], "verdict": "uphold",
            "reasons": ["replay matched"], "confidence": 0.9}])],
            model="reviewer-model")
        reviewer = FalsificationReviewer(provider, store, run_id="active",
                                         tools=tools)
        result = reviewer.review_and_apply(tools)
        assert result["counts"]["uphold"] == 1
        assert len(provider.calls) == 1
        decision = result["decisions"][0]
        assert decision["replay_verified"] is True
        assert tools.findings[0]["replay_verified"] is True
        replayed = [e for e in store.list_events(limit=300)
                    if e.event_type == "finding.replayed"]
        assert replayed and replayed[0].payload["matched"] is True
        store.close()
    finally:
        lab.close()


def test_active_reviewer_replay_mismatch_downgrades_without_llm(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, target=lab.base)
        baseline = store.put_evidence(b"baseline", "text/plain",
                                      run_id="active", tool="http_request",
                                      tool_call_id="c-base")
        response = tools.execute("http_request", {"method": "GET",
                                                  "url": lab.base + "/"},
                                 {"role": "worker", "intent_id": "i1"})
        digest = response["evidence_sha256"]
        recorded = tools.execute("record_finding", {
            "title": "Root issue", "severity": "medium", "verified": True,
            "evidence": '{"ok": true}', "verification_method": "replay",
            "evidence_sha256": digest, "evidence_quote": '"ok": true',
            "caller_privilege": "anonymous", "upstream_verified": True,
            "stubbed_components": [], "negative_control_sha256": baseline,
            "replay_request": {"method": "GET", "url": lab.base + "/"},
        }, {"role": "worker", "intent_id": "i1"})
        assert recorded["status"] == "confirmed", recorded
        lab.body = b'{"ok": false}'
        provider = ScriptedProvider(responses=[], model="reviewer-model")
        reviewer = FalsificationReviewer(provider, store, run_id="active",
                                         tools=tools)
        result = reviewer.review_and_apply(tools)
        assert result["counts"]["downgrade_held"] == 1
        assert provider.calls == []
        held = tools.held_findings[0]
        assert "replay" in held["held_reason"]
        replayed = [e for e in store.list_events(limit=300)
                    if e.event_type == "finding.replayed"]
        assert replayed and replayed[0].payload["matched"] is False
        store.close()
    finally:
        lab.close()
