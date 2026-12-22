"""Hermetic tests for typed delivery, proof levels, completeness, and reviewer."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.cli import resolve_reviewer_model
from lasr.delivery import (DELIVERY_SCHEMA_VERSION, REQUIRED_KEYS,
                           CompletenessGate, build_delivery, finalize_delivery,
                           proof_level_for_finding, render_markdown,
                           repair_delivery)
from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.providers import (ProviderProfile, ProviderStore, ResolvedProvider,
                            resolve_reviewer_provider)
from lasr.reviewer import FalsificationReviewer, collect_intent_traces
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor

TARGET = "http://127.0.0.1:9"
BASELINE = hashlib.sha256(b"baseline").hexdigest()


def _tools(tmp_path, run_id="r1"):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id=run_id, workspace=tmp_path / "ws",
                         scope=HuntScope.build(TARGET))
    store.append("hunt.started", {"run_id": run_id, "goal": "test goal",
                                  "target": TARGET, "scope": ["127.0.0.1:9"]})
    return tools, store


def _confirmed(tools, store, *, title="Confirmed issue", quote="hello",
               body=b"hello world", intent_id="i1"):
    digest = store.put_evidence(body, "text/plain", run_id="r1",
                                tool="http_request", tool_call_id="c1")
    store.put_evidence(b"baseline", "text/plain", run_id="r1",
                       tool="http_request", tool_call_id="c-base")
    result = tools.execute("record_finding", {
        "title": title, "severity": "high", "verified": True,
        "evidence": quote, "verification_method": "replayed request",
        "evidence_sha256": digest, "evidence_quote": quote,
        "caller_privilege": "user", "upstream_verified": True,
        "stubbed_components": [], "negative_control_sha256": BASELINE},
        {"role": "worker", "intent_id": intent_id})
    assert result["status"] == "confirmed", result
    return result["id"], digest


def _review_json(reviews):
    return text_response(json.dumps({"reviews": reviews}))


def test_proof_levels_and_evidence_change_downgrades(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    digest = store.put_evidence(b"hello world", "text/plain")
    base = {"id": "f1", "evidence_sha256": digest}
    assert proof_level_for_finding({"id": "f0"}, store) == 0
    assert proof_level_for_finding(base, store) == 1
    quoted = {**base, "evidence_quote": "hello"}
    assert proof_level_for_finding(quoted, store) == 2
    assert proof_level_for_finding(quoted, store, verified_ids={"f1"}) == 3
    assert proof_level_for_finding({**quoted, "proof_event_id": "ev"},
                                   store) == 3
    assert proof_level_for_finding(quoted, store,
                                   upheld_ids={"f1"}) == 4
    assert proof_level_for_finding({**quoted, "reviewer_verdict": "uphold"},
                                   store) == 4
    # A reviewer downgrade drops the proof level back to quoted.
    assert proof_level_for_finding({**quoted, "reviewer_verdict": "downgrade_held",
                                    "proof_event_id": "ev"}, store) == 2
    # Evidence change or deletion downgrades even a verified finding.
    assert proof_level_for_finding({**base, "evidence_quote": "changed",
                                    "proof_event_id": "ev"}, store) == 1
    assert proof_level_for_finding({**quoted, "evidence_sha256": "0" * 64,
                                    "proof_event_id": "ev"}, store) == 0
    store.close()


def test_build_delivery_and_completeness_gate_from_ledger(tmp_path):
    tools, store = _tools(tmp_path)
    fid, digest = _confirmed(tools, store)
    held = tools.execute("record_finding", {
        "title": "Maybe SQLi", "severity": "medium"}, {"role": "worker"})
    assert held["status"] == "held"
    dup = tools.execute("record_finding", {
        "title": "Confirmed issue", "severity": "high", "verified": True,
        "evidence": "hello", "verification_method": "replayed request",
        "evidence_sha256": digest, "evidence_quote": "hello",
        "caller_privilege": "user", "upstream_verified": True,
        "stubbed_components": [], "negative_control_sha256": BASELINE},
        {"role": "worker", "intent_id": "i2"})
    assert dup["status"] == "duplicate"
    note = tools.execute("add_note", {
        "text": "root answered hello", "kind": "fact",
        "source": "target_response", "evidence_sha256": digest,
        "evidence_quote": "hello"}, {"role": "worker", "intent_id": "i1"})
    assert note["recorded"]

    delivery = build_delivery(store, "r1")
    assert delivery["schema_version"] == DELIVERY_SCHEMA_VERSION
    for key in REQUIRED_KEYS:
        assert key in delivery
    assert delivery["run_id"] == "r1"
    assert delivery["goal"] == "test goal"
    assert len(delivery["findings"]) == 1
    finding = delivery["findings"][0]
    assert finding["id"] == fid and finding["proof_level"] == 3
    assert finding["proof_label"] == "verified"
    assert finding["duplicate_count"] == 1
    assert len(delivery["held_findings"]) == 1
    assert delivery["held_findings"][0]["proof_level"] == 0
    assert delivery["proof_summary"] == {
        "levels": {"0": 1, "1": 0, "2": 0, "3": 1, "4": 0},
        "confirmed": 1, "held": 1, "verified_confirmed": 1,
        "reviewed_upheld": 0, "highest_level": 3}
    assert delivery["evidence_index"] == [{
        "sha256": digest, "exists": True, "size": 11,
        "used_by": sorted([fid, note["id"]])}]
    assert delivery["coverage"]["cells"] > 0
    assert delivery["matrix"]["counts"]["total"] == delivery["coverage"]["cells"]
    assert delivery["limitations"]

    gate = CompletenessGate(store)
    result = gate.check(delivery)
    assert result.passed, result.errors
    assert result.score == 1.0
    markdown = render_markdown(delivery)
    assert "## Proof summary" in markdown
    assert "## Coverage matrix" in markdown
    assert "Legend: . untested, T tested, B blocked, F finding." in markdown
    assert fid in markdown

    # Tampering with the contract is caught by the deterministic gate.
    for mutate, needle in (
        (lambda d: d.pop("summary"), "missing required field: summary"),
        (lambda d: d.__setitem__("schema_version", 99), "schema_version"),
        (lambda d: d["findings"][0].__setitem__("proof_level", 2),
         "proof_level >= 3"),
        (lambda d: d["findings"][0].__setitem__("evidence_quote", "absent"),
         "quote not found in evidence"),
        (lambda d: d["findings"][0].__setitem__("evidence_sha256", "0" * 64),
         "evidence blob is missing"),
        (lambda d: d["matrix"]["counts"].__setitem__("total", 999),
         "matrix.counts.total"),
        (lambda d: d["held_findings"][0].__setitem__("held_reason", ""),
         "requires held_reason"),
        (lambda d: d["evidence_index"][0].__setitem__("size", 999),
         "evidence_index size mismatch"),
    ):
        broken = json.loads(json.dumps(delivery))
        mutate(broken)
        check = gate.check(broken)
        assert not check.passed, needle
        assert any(needle in error for error in check.errors), check.errors

    # A confirmed finding without a finding.verified event fails the gate.
    store2 = EventStore(tmp_path / "other.db")
    digest2 = store2.put_evidence(b"hello world", "text/plain")
    store2.append("hunt.started", {"run_id": "r2", "goal": "g",
                                   "target": TARGET, "scope": []})
    store2.append("hunt.finding", {
        "run_id": "r2", "id": "f9", "title": "Unverified", "severity": "high",
        "status": "confirmed", "evidence": "hello",
        "verification_method": "replay", "verified": True,
        "evidence_sha256": digest2, "evidence_quote": "hello"})
    unverified = build_delivery(store2, "r2")
    assert unverified["findings"][0]["proof_level"] == 2
    check = CompletenessGate(store2).check(unverified)
    assert not check.passed
    assert any("finding.verified" in error for error in check.errors)
    store2.close()
    store.close()


def test_repair_delivery_bounded_turn_and_finalize(tmp_path):
    tools, store = _tools(tmp_path)
    _confirmed(tools, store)
    delivery = build_delivery(store, "r1")
    broken = json.loads(json.dumps(delivery))
    broken.pop("limitations")
    broken["summary"] = ""
    gate = CompletenessGate(store)
    assert not gate.check(broken).passed
    provider = ScriptedProvider(responses=[
        text_response(json.dumps({"summary": "repaired summary",
                                  "limitations": ["none"]}))],
        model="repair-model")
    calls = []
    reserved = []
    repaired, info = repair_delivery(
        provider, broken, gate.check(broken).errors, gate=gate,
        reserve_llm=lambda: reserved.append(True),
        on_call=lambda response, messages: calls.append((response, messages)))
    assert info["attempted"] and info["succeeded"], info
    assert info["model"] == "repair-model"
    assert reserved == [True] and len(calls) == 1
    assert repaired["summary"] == "repaired summary"
    assert gate.check(repaired).passed

    # A non-JSON or still-incomplete repair leaves the original delivery intact.
    bad = ScriptedProvider(responses=[text_response("not json")],
                           model="repair-model")
    original, bad_info = repair_delivery(
        bad, broken, gate.check(broken).errors, gate=gate)
    assert original == broken and not bad_info["succeeded"]
    assert bad_info["errors_after"]

    # finalize_delivery builds, checks, and repairs once when needed.
    summary = type("Summary", (), {
        "goal": "", "target": TARGET, "status": "finished",
        "final_message": "", "alerts": []})()
    store.append("hunt.started", {"run_id": "r3", "goal": "",
                                  "target": TARGET, "scope": []})
    fixed, completeness, repair_info = finalize_delivery(
        store, "r3", summary,
        repair_provider=ScriptedProvider(
            responses=[text_response(json.dumps({"goal": "repaired goal"}))],
            model="repair-model"))
    assert repair_info["attempted"] and repair_info["succeeded"]
    assert completeness["passed"] and fixed["goal"] == "repaired goal"
    store.close()


def test_reviewer_verdicts_events_and_apply(tmp_path):
    tools, store = _tools(tmp_path)
    f1, _ = _confirmed(tools, store, title="Alpha issue")
    f2, _ = _confirmed(tools, store, title="Beta issue")
    f3, _ = _confirmed(tools, store, title="Gamma issue")
    provider = ScriptedProvider(responses=[_review_json([
        {"finding_id": f1, "verdict": "uphold", "reasons": ["evidence holds"],
         "missing_evidence": [], "confidence": 0.9},
        {"finding_id": f2, "verdict": "downgrade_held",
         "reasons": ["missing precondition"], "missing_evidence": ["setup"],
         "confidence": 0.4},
        {"finding_id": f3, "verdict": "reject", "reasons": ["expected behavior"],
         "missing_evidence": [], "confidence": 0.2},
    ])], model="reviewer-model")
    reviewer = FalsificationReviewer(provider, store, run_id="r1")
    result = reviewer.review_and_apply(tools)
    assert result["counts"] == {"uphold": 1, "downgrade_held": 1, "reject": 1}
    assert [f["id"] for f in tools.findings] == [f1]
    assert {f["id"] for f in tools.held_findings} == {f2, f3}
    for finding in tools.held_findings:
        assert finding["status"] == "held"
        assert "reviewer" in finding["held_reason"]
    events = [e for e in store.list_events(limit=200)
              if e.event_type == "finding.reviewed"]
    assert len(events) == 3
    assert {e.payload["finding_id"] for e in events} == {f1, f2, f3}
    assert all(e.payload["run_id"] == "r1" for e in events)

    delivery = build_delivery(store, "r1")
    assert delivery["proof_summary"]["reviewed_upheld"] == 1
    assert delivery["proof_summary"]["held"] == 2
    by_id = {f["id"]: f for f in (*delivery["findings"],
                                  *delivery["held_findings"])}
    assert by_id[f1]["proof_level"] == 4
    assert by_id[f2]["proof_level"] == 2
    assert by_id[f3]["proof_level"] == 2
    assert delivery["reviewer"]["verdicts"] == {
        "uphold": 1, "downgrade_held": 1, "reject": 1}
    assert delivery["reviewer"]["models"] == ["scripted"]
    assert CompletenessGate(store).check(delivery).passed

    # Already reviewed findings are skipped unless force=True.
    second = FalsificationReviewer(
        ScriptedProvider(responses=[], model="reviewer-model"), store,
        run_id="r1")
    assert second.review_and_apply(tools)["decisions"] == []
    forced = FalsificationReviewer(
        ScriptedProvider(responses=[_review_json([
            {"finding_id": f1, "verdict": "uphold", "reasons": ["again"],
             "confidence": 0.8}])], model="reviewer-model"), store, run_id="r1")
    assert len(forced.review_and_apply(tools, force=True)["decisions"]) == 1
    store.close()


def test_reviewer_batches_caps_failures_unbound_and_traces(tmp_path):
    tools, store = _tools(tmp_path)
    f1, _ = _confirmed(tools, store, title="One issue", intent_id="i1")
    f2, _ = _confirmed(tools, store, title="Two issue", intent_id="i1")
    f3, _ = _confirmed(tools, store, title="Three issue", intent_id="i2")
    store.append("hunt.tool_call", {
        "run_id": "r1", "tool": "http_request", "role": "worker",
        "intent_id": "i1", "arguments": {"method": "GET", "url": TARGET + "/"}})
    traces = collect_intent_traces(store, "r1")
    http_traces = [item for item in traces["i1"]
                   if item["tool"] == "http_request"]
    assert http_traces and http_traces[0]["arguments"]["url"] == TARGET + "/"

    # Batch size 2, max calls 1: only the first batch is sent; second skipped.
    provider = ScriptedProvider(responses=[_review_json([
        {"finding_id": f1, "verdict": "uphold", "reasons": ["ok"],
         "confidence": 0.9},
        {"finding_id": f2, "verdict": "uphold", "reasons": ["ok"],
         "confidence": 0.9},
    ])], model="reviewer-model")
    reviewer = FalsificationReviewer(provider, store, run_id="r1",
                                     max_calls=1, batch_size=2)
    result = reviewer.review_and_apply(tools, intent_traces=traces)
    assert result["counts"]["uphold"] == 2
    assert len(provider.calls) == 1
    payload = json.loads(provider.calls[0]["messages"][1]["content"])
    assert {item["finding_id"] for item in payload["findings"]} == {f1, f2}
    assert any(item["tool"] == "http_request"
               for item in payload["findings"][0]["trace"])
    skipped = [e for e in store.list_events(limit=200)
               if e.event_type == "finding.review_skipped"]
    assert skipped and skipped[-1].payload["reason"] == "max_reviewer_calls"
    assert skipped[-1].payload["finding_ids"] == [f3]

    # Invalid reviewer output records a failure and leaves the finding alone.
    store2 = EventStore(tmp_path / "fail.db")
    tools2 = ToolExecutor(store=store2, run_id="r2",
                          workspace=tmp_path / "ws2",
                          scope=HuntScope.build(TARGET))
    store2.append("hunt.started", {"run_id": "r2", "goal": "g",
                                   "target": TARGET, "scope": []})
    f4, _ = _confirmed(tools2, store2, title="Four issue")
    bad = FalsificationReviewer(
        ScriptedProvider(responses=[text_response("not json")],
                         model="reviewer-model"), store2, run_id="r2")
    assert bad.review_and_apply(tools2)["decisions"] == []
    failures = [e for e in store2.list_events(limit=200)
                if e.event_type == "finding.review_failed"]
    assert failures and failures[0].payload["finding_ids"] == [f4]

    # Unbound confirmed claims never reach the reviewer model.
    store3 = EventStore(tmp_path / "unbound.db")
    tools3 = ToolExecutor(store=store3, run_id="r3",
                          workspace=tmp_path / "ws3",
                          scope=HuntScope.build(TARGET))
    store3.append("hunt.started", {"run_id": "r3", "goal": "g",
                                   "target": TARGET, "scope": []})
    store3.append("hunt.finding", {
        "run_id": "r3", "id": "unbound", "title": "Unbound", "severity": "low",
        "status": "confirmed", "evidence": "claim", "verification_method": "x",
        "verified": True, "evidence_sha256": "", "evidence_quote": ""})
    tools3.findings.append({"id": "unbound", "title": "Unbound",
                            "severity": "low", "status": "confirmed",
                            "evidence": "claim", "verification_method": "x",
                            "evidence_sha256": "", "evidence_quote": ""})
    unbound_provider = ScriptedProvider(responses=[], model="reviewer-model")
    unbound = FalsificationReviewer(unbound_provider, store3, run_id="r3")
    unbound_result = unbound.review_and_apply(tools3)
    # The model is never called, but the claim must not stay confirmed: a
    # deterministic verdict holds it instead of silently skipping it.
    assert unbound_provider.calls == []
    assert [d["finding_id"] for d in unbound_result["decisions"]] == ["unbound"]
    assert unbound_result["decisions"][0]["verdict"] == "downgrade_held"
    assert tools3.findings == []
    assert [f["id"] for f in tools3.held_findings] == ["unbound"]
    skipped = [e for e in store3.list_events(limit=200)
               if e.event_type == "finding.review_skipped"]
    assert any(e.payload.get("reason") == "unbound_evidence" for e in skipped)
    store3.close()
    store2.close()
    store.close()


@pytest.fixture()
def target_server():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append({"path": self.path, "headers": dict(self.headers)})
            payload = json.dumps({"ok": True, "path": self.path,
                                  "echo": ""}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", seen
    server.shutdown()


def _response_digest(path="/"):
    return hashlib.sha256(json.dumps({"ok": True, "path": path,
                                      "echo": ""}).encode()).hexdigest()


def test_hunt_engine_runs_reviewer_and_builds_delivery(tmp_path, target_server):
    base, _ = target_server
    provider = ScriptedProvider(responses=[
        tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                           call_id="c1"),
        tool_call_response("record_finding", {
            "title": "Root issue", "severity": "medium", "verified": True,
            "evidence": "root returned ok", "verification_method": "replay",
            "evidence_sha256": _response_digest("/"),
            "evidence_quote": '"ok": true',
            "caller_privilege": "anonymous", "upstream_verified": True,
            "stubbed_components": [], "negative_control_sha256": BASELINE},
            call_id="c2"),
        text_response("done"),
    ], model="worker-model")
    reviewer_provider = ScriptedProvider(responses=[_review_json([
        {"finding_id": "placeholder", "verdict": "uphold",
         "reasons": ["evidence holds"], "confidence": 0.9}])],
        model="reviewer-model")
    store = EventStore(tmp_path / "lasr.db")
    store.put_evidence(b"baseline", "text/plain")
    config = HuntConfig(goal="find root issue", target=base,
                        workspace=tmp_path / "ws", max_steps=10,
                        max_tool_calls=10)
    summary = HuntEngine(provider, store, config,
                         reviewer_provider=reviewer_provider).run()
    # The scripted reviewer needs the real finding id; rewrite its response.
    assert summary.status == "finished"
    assert summary.findings and summary.findings[0].get("reviewer_verdict", "") == ""
    assert summary.reviewer["failed"] == 1
    assert summary.delivery_completeness["passed"]
    assert summary.delivery["findings"][0]["proof_level"] == 3
    assert summary.proof_summary["verified_confirmed"] == 1
    assert summary.llm_calls == 4  # 3 worker calls + 1 reviewer call
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == 4
    types = [e.event_type for e in store.list_events(limit=200)]
    assert "finding.review_failed" in types and "hunt.reviewer" in types
    assert "hunt.delivery" in types and types[-1] == "hunt.summary"
    store.close()

    # Now a reviewer that upholds the real finding id raises it to level 4.
    store = EventStore(tmp_path / "lasr2.db")
    provider = ScriptedProvider(responses=[
        tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                           call_id="c1"),
        tool_call_response("record_finding", {
            "title": "Root issue", "severity": "medium", "verified": True,
            "evidence": "root returned ok", "verification_method": "replay",
            "evidence_sha256": _response_digest("/"),
            "evidence_quote": '"ok": true',
            "caller_privilege": "anonymous", "upstream_verified": True,
            "stubbed_components": [], "negative_control_sha256": BASELINE},
            call_id="c2"),
        text_response("done"),
    ], model="worker-model")

    def review_call(messages, tools):
        payload = json.loads(messages[1]["content"])
        fid = payload["findings"][0]["finding_id"]
        return _review_json([{"finding_id": fid, "verdict": "uphold",
                              "reasons": ["evidence holds"],
                              "confidence": 0.9}])

    reviewer_provider = ScriptedProvider(responses=[review_call],
                                         model="reviewer-model")
    store.put_evidence(b"baseline", "text/plain")
    summary = HuntEngine(provider, store, config,
                         reviewer_provider=reviewer_provider).run()
    assert summary.findings[0]["reviewer_verdict"] == "uphold"
    assert summary.delivery["findings"][0]["proof_level"] == 4
    assert summary.proof_summary["reviewed_upheld"] == 1
    assert summary.reviewer["verdicts"]["uphold"] == 1
    assert summary.delivery_completeness["passed"]
    store.close()


def test_team_engine_reviewer_downgrade_moves_finding_to_held(tmp_path,
                                                              target_server):
    base, _ = target_server
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Check root", "instruction": "GET / and record a finding",
            "reason": "prove reviewer downgrade path", "skill": "api-recon"},
            call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("http_request", {"method": "GET", "url": base + "/"},
                           call_id="w1"),
        tool_call_response("record_finding", {
            "title": "Root issue", "severity": "medium", "verified": True,
            "evidence": "root returned ok", "verification_method": "replay",
            "evidence_sha256": _response_digest("/"),
            "evidence_quote": '"ok": true',
            "caller_privilege": "anonymous", "upstream_verified": True,
            "stubbed_components": [], "negative_control_sha256": BASELINE},
            call_id="w2"),
        text_response("done"),
    ], model="worker-model")

    def downgrade(messages, tools):
        payload = json.loads(messages[1]["content"])
        fid = payload["findings"][0]["finding_id"]
        return _review_json([{"finding_id": fid,
                              "verdict": "downgrade_held",
                              "reasons": ["missing precondition"],
                              "missing_evidence": ["auth setup"],
                              "confidence": 0.4}])

    reviewer_provider = ScriptedProvider(responses=[downgrade],
                                         model="reviewer-model")
    store = EventStore(tmp_path / "lasr.db")
    store.put_evidence(b"baseline", "text/plain")
    config = HuntConfig(goal="find root issue", target=base,
                        workspace=tmp_path / "ws", mode="team", workers=1,
                        max_rounds=3, max_llm_calls=20, max_tool_calls=20)
    summary = TeamEngine(planner, worker, store, config,
                         reviewer_provider=reviewer_provider).run()
    assert summary.status == "finished"
    assert summary.findings == []
    assert len(summary.held_findings) == 1
    held = summary.held_findings[0]
    assert held["reviewer_verdict"] == "downgrade_held"
    assert "reviewer downgrade_held" in held["held_reason"]
    assert summary.per_role["reviewer"]["llm_calls"] == 1
    assert summary.per_role["reviewer"]["model"] == "reviewer-model"
    assert summary.reviewer["verdicts"]["downgrade_held"] == 1
    assert summary.delivery["held_findings"][0]["proof_level"] == 2
    assert summary.delivery_completeness["passed"], \
        summary.delivery_completeness["errors"]
    types = [e.event_type for e in store.list_events(limit=300)]
    assert "finding.reviewed" in types and "hunt.reviewer" in types
    assert "hunt.delivery" in types and types[-1] == "hunt.summary"
    rows = store._db.execute("SELECT COUNT(*) AS n FROM usage_ledger").fetchone()
    assert rows["n"] == summary.llm_calls
    store.close()


def test_reviewer_model_routing_and_profile_field(tmp_path, monkeypatch):
    args = type("Args", (), {"reviewer_model": None, "worker_model": None})()
    monkeypatch.delenv("LASR_REVIEWER_MODEL", raising=False)
    assert resolve_reviewer_model(args, "worker-model") == "worker-model"
    monkeypatch.setenv("LASR_REVIEWER_MODEL", "env-reviewer")
    assert resolve_reviewer_model(args, "worker-model") == "env-reviewer"
    args.reviewer_model = "flag-reviewer"
    assert resolve_reviewer_model(args, "worker-model") == "flag-reviewer"

    worker_spec = ResolvedProvider("worker-profile", "http://worker.test/v1",
                                   "worker-key", "worker-model",
                                   "high", "worker_flag")
    plain = type("Args", (), {"provider": None, "reviewer_provider": None,
                              "reviewer_model": None, "worker_model": None})()
    monkeypatch.delenv("LASR_REVIEWER_MODEL", raising=False)
    spec = resolve_reviewer_provider(plain, worker_spec, env={})
    assert spec.base_url == "http://worker.test/v1"
    assert spec.api_key == "worker-key"
    assert spec.model == "worker-model"
    spec = resolve_reviewer_provider(plain, worker_spec,
                                     env={"LASR_REVIEWER_MODEL": "rev-env"})
    assert spec.model == "rev-env" and spec.base_url == worker_spec.base_url

    store = ProviderStore(tmp_path / "providers.json")
    store.add(ProviderProfile(name="rev", base_url="http://reviewer.test/v1",
                              model="rev-model", reviewer_model="rev-role",
                              api_key="rev-key"), make_default=True)
    explicit = type("Args", (), {"provider": None, "reviewer_provider": "rev",
                                 "reviewer_model": None, "worker_model": None})()
    spec = resolve_reviewer_provider(explicit, worker_spec, env={}, store=store)
    assert spec.profile_name == "rev"
    assert spec.base_url == "http://reviewer.test/v1"
    assert spec.api_key == "rev-key"
    assert spec.model == "rev-role"
    profile = store.get("rev")
    assert profile.public_dict()["reviewer_model"] == "rev-role"
    assert "rev-key" not in json.dumps(profile.public_dict())


class FakeRepairServer:
    def __init__(self, response: dict):
        self.response = response
        self.requests = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode() or "{}")
                server.requests.append(body)
                payload = json.dumps(server.response).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def test_cli_delivery_json_markdown_out_and_repair(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="r1",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(TARGET))
    store.append("hunt.started", {"run_id": "r1", "goal": "cli goal",
                                  "target": TARGET, "scope": ["127.0.0.1:9"]})
    _confirmed(tools, store)
    store.append("hunt.summary", {"run_id": "r1", "status": "finished",
                                  "final_message": "done"})
    store.close()
    db = tmp_path / "lasr.db"
    env = {**os.environ}
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "delivery", "--db", str(db),
         "--json"], capture_output=True, text=True, env=env)
    assert listed.returncode == 0, listed.stderr
    payload = json.loads(listed.stdout)
    assert payload["delivery"]["run_id"] == "r1"
    assert payload["completeness"]["passed"] is True
    assert payload["delivery"]["proof_summary"]["confirmed"] == 1
    assert payload["repair"]["attempted"] is False

    markdown = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "delivery", "--db", str(db),
         "--markdown"], capture_output=True, text=True, env=env)
    assert markdown.returncode == 0, markdown.stderr
    assert "## Confirmed findings" in markdown.stdout
    assert "Legend:" in markdown.stdout

    out_path = tmp_path / "out" / "delivery.json"
    written = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "delivery", "--db", str(db),
         "--out", str(out_path)], capture_output=True, text=True, env=env)
    assert written.returncode == 0, written.stderr
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o600
    assert json.loads(out_path.read_text())["run_id"] == "r1"

    # Repair path: a run with an empty goal fails the gate, then one repair
    # turn fixes it through an OpenAI-compatible fake server.
    repair_db = tmp_path / "repair.db"
    store = EventStore(repair_db)
    store.append("hunt.started", {"run_id": "r2", "goal": "",
                                  "target": TARGET, "scope": []})
    store.append("hunt.summary", {"run_id": "r2", "status": "finished",
                                  "final_message": "done"})
    store.close()
    server = FakeRepairServer({
        "choices": [{"message": {"role": "assistant",
                                 "content": json.dumps({"goal": "repaired goal"})},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        "model": "repair-model"})
    try:
        repair_env = {**env, "LASR_LLM_BASE_URL": server.base_url,
                      "LASR_LLM_API_KEY": "test-key",
                      "LASR_LLM_MODEL": "repair-model"}
        repaired = subprocess.run(
            [sys.executable, "-m", "lasr.cli", "delivery", "--db",
             str(repair_db), "--repair", "--json"],
            capture_output=True, text=True, env=repair_env)
        assert repaired.returncode == 0, repaired.stderr
        result = json.loads(repaired.stdout)
        assert result["repair"]["attempted"] and result["repair"]["succeeded"]
        assert result["delivery"]["goal"] == "repaired goal"
        assert result["completeness"]["passed"] is True
        assert server.requests and server.requests[0]["model"] == "repair-model"
        assert "test-key" not in repaired.stdout
    finally:
        server.close()
