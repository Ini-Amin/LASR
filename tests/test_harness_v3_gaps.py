"""Comprehensive tests for LASR harness v3 upgrades."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from lasr.harness import (HarnessAdapter, HarnessConflict, HarnessError,
                          _canonical)
from lasr.harness_mcp import COORDINATOR_TOOLS, HarnessMCPServer, TOOLS
from lasr.leases import LeaseConflict
from lasr.output import parse_frame
from lasr.store import EventStore, IdempotencyConflict

ROOT = Path(__file__).resolve().parents[1]


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: ANN002
        pass

    def _send(self, status: int, body: bytes,
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/item/2":
            self._send(200, b'{"owner":"bob","secret_note":"bob-leak-42"}',
                       {"Content-Type": "application/json",
                        "Set-Cookie": "sid=super-secret-cookie-val"})
        elif path == "/api/item/1":
            self._send(403, b'{"error":"denied"}',
                       {"Content-Type": "application/json"})
        elif path == "/api/long":
            self._send(200, b"A" * 100 + b"B" * 100,
                       {"Content-Type": "text/plain"})
        else:
            self._send(404, b"missing")


@pytest.fixture()
def lab_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _packet(run_id: str = "run-1", intent_id: str = "intent-1", **overrides):
    data = {
        "schema_version": "0.1.0",
        "run_id": run_id,
        "intent_id": intent_id,
        "idempotency_key": f"task-{run_id}-{intent_id}",
        "target": "127.0.0.1",
        "scope": ["127.0.0.1/api"],
        "objective": "Test owner authorization on /api/item",
        "constraints": ["local lab only"],
        "budget": {"tool_calls": 10, "minutes": 10, "tokens": 1000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 60,
    }
    data.update(overrides)
    return data


def _result(run_id: str = "run-1", intent_id: str = "intent-1", **overrides):
    data = {
        "schema_version": "0.1.0",
        "run_id": run_id,
        "intent_id": intent_id,
        "idempotency_key": f"res-{run_id}-{intent_id}",
        "status": "rejected",
        "summary": "No issue found",
        "evidence_refs": [],
        "negative_control_ref": None,
        "coverage_delta": [],
        "blockers": [],
        "next_intent": None,
        "usage": {"tool_calls": 2, "minutes": 1.0, "tokens": 100},
    }
    data.update(overrides)
    return data


def _make_harness(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    adapter.create_run(run_id="run-1", target="127.0.0.1",
                       scope=["127.0.0.1/api"])
    adapter.add_intent(_packet())
    return adapter, store


def test_claim_replay_uses_hashed_lease_and_returns_remaining_budget(tmp_path):
    adapter, store = _make_harness(tmp_path)
    try:
        c1 = adapter.claim(run_id="run-1", intent_id="intent-1",
                           worker_id="w1", idempotency_key="claim-key-0001")
        assert c1["claim_token"]
        assert c1["remaining_budget"] == {
            "tool_calls": 10, "minutes": 10.0,
            "tokens": 1000, "over_budget": False,
        }
        stored = adapter.leases.get("harness:run-1:intent-1")
        assert stored is not None
        assert stored["token"].startswith("sha256:")
        assert stored["token"] != c1["claim_token"]

        replay_ok = adapter.claim(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            idempotency_key="claim-key-0001", claim_token=c1["claim_token"])
        assert replay_ok["claim_token"] == c1["claim_token"]
        assert replay_ok["lease_active"] is True
        assert replay_ok["remaining_budget"]["tool_calls"] == 10

        # Presenting the stored sha256 digest instead of plaintext must fail.
        replay_hash = adapter.claim(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            idempotency_key="claim-key-0001", claim_token=stored["token"])
        assert replay_hash["claim_token"] is None
        assert replay_hash["lease_active"] is False
    finally:
        store.close()


def test_release_claim_and_reopen_force_lifecycle(tmp_path):
    adapter, store = _make_harness(tmp_path)
    try:
        c1 = adapter.claim(run_id="run-1", intent_id="intent-1",
                           worker_id="w1", idempotency_key="claim-w1-0001")
        hb = adapter.heartbeat(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=c1["claim_token"], idempotency_key="hb-w1-0001",
            usage={"tool_calls": 3, "minutes": 1.5, "tokens": 250})
        assert hb["remaining_budget"] == {
            "tool_calls": 7, "minutes": 8.5, "tokens": 750, "over_budget": False,
        }

        rel = adapter.release_claim(
            "run-1", "intent-1", "w1", c1["claim_token"],
            reason="yielding to specialist", idempotency_key="rel-w1-0001")
        assert rel["status"] == "pending"
        assert rel["released"] is True
        assert rel["remaining_budget"]["tool_calls"] == 7

        # Replay release_claim works; conflicting payload fails.
        rel_replay = adapter.release_claim(
            "run-1", "intent-1", "w1", c1["claim_token"],
            reason="yielding to specialist", idempotency_key="rel-w1-0001")
        assert rel_replay["idempotent_replay"] is True
        with pytest.raises(IdempotencyConflict):
            adapter.release_claim(
                "run-1", "intent-1", "w1", c1["claim_token"],
                reason="different reason", idempotency_key="rel-w1-0001")

        # Stale token cannot be used anymore.
        with pytest.raises(HarnessConflict):
            adapter.heartbeat(
                run_id="run-1", intent_id="intent-1", worker_id="w1",
                claim_token=c1["claim_token"], idempotency_key="hb-stale-1")

        # Second worker claims immediately without waiting 60s.
        c2 = adapter.claim(run_id="run-1", intent_id="intent-1",
                           worker_id="w2", idempotency_key="claim-w2-0002")
        assert c2["attempt"] == 2
        assert c2["remaining_budget"]["tool_calls"] == 7

        # Default reopen(force=False) rejects running intent.
        with pytest.raises(HarnessConflict):
            adapter.reopen(run_id="run-1", intent_id="intent-1",
                           reason="stuck", idempotency_key="reopen-no-force")

        # reopen(force=True) unsticks running intent via force_release.
        forced = adapter.reopen(
            run_id="run-1", intent_id="intent-1",
            reason="worker-2 hung", idempotency_key="reopen-force-1",
            force=True)
        assert forced["status"] == "pending"
        assert forced["forced"] is True

        events = store.events_by_type("harness.intent_reopened")
        assert events[-1].payload["forced"] is True

        # Stuck worker-2 token is permanently fenced.
        with pytest.raises((HarnessConflict, LeaseConflict)):
            adapter.submit_result(
                _result(), worker_id="w2", claim_token=c2["claim_token"])

        # Worker-3 can claim right away.
        c3 = adapter.claim(run_id="run-1", intent_id="intent-1",
                           worker_id="w3", idempotency_key="claim-w3-0003")
        assert c3["attempt"] == 3

        # Terminal intent still rejects force=True reopen.
        adapter.submit_result(
            _result(idempotency_key="res-terminal-1", status="rejected"),
            worker_id="w3", claim_token=c3["claim_token"])
        with pytest.raises(HarnessConflict):
            adapter.reopen(run_id="run-1", intent_id="intent-1",
                           reason="cannot reopen done",
                           idempotency_key="reopen-done-force", force=True)
    finally:
        store.close()


def test_remaining_budget_and_null_tokens_and_conflict_details(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="127.0.0.1",
                           scope=["127.0.0.1/api"])
        adapter.add_intent(_packet(
            budget={"tool_calls": 5, "minutes": 4.0, "tokens": None}))
        c = adapter.claim(run_id="run-1", intent_id="intent-1",
                          worker_id="w1", idempotency_key="claim-key-0001")
        assert c["remaining_budget"] == {
            "tool_calls": 5, "minutes": 4.0,
            "tokens": None, "over_budget": False,
        }
        adapter.heartbeat(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=c["claim_token"], idempotency_key="hb-key-0001",
            usage={"tool_calls": 2, "minutes": 1.5, "tokens": 50})
        st = adapter.status("run-1")
        assert st["intents"][0]["remaining_budget"] == {
            "tool_calls": 3, "minutes": 2.5,
            "tokens": None, "over_budget": False,
        }
        with pytest.raises(HarnessConflict) as exc_info:
            adapter.heartbeat(
                run_id="run-1", intent_id="intent-1", worker_id="w1",
                claim_token=c["claim_token"], idempotency_key="hb-key-0002",
                usage={"tool_calls": 6, "minutes": 1.5})
        assert exc_info.value.details is not None
        assert exc_info.value.details["remaining_budget"]["tool_calls"] == 3
        assert exc_info.value.details["projected_remaining_budget"]["over_budget"] is True
    finally:
        store.close()


def test_complete_intent_atomic_prevalidation_and_evidence_required(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="127.0.0.1",
                           scope=["127.0.0.1/api"])
        adapter.add_intent(_packet(
            evidence_required=["response", "negative_control", "log"],
            budget={"tool_calls": 5, "minutes": 5.0, "tokens": 500}))
        c = adapter.claim(run_id="run-1", intent_id="intent-1",
                          worker_id="w1", idempotency_key="claim-key-0001")

        # 1. Over-budget complete_intent fails BEFORE storing blobs or losing lease.
        with pytest.raises(HarnessConflict) as over_exc:
            adapter.complete_intent(
                _result(status="confirmed",
                        usage={"tool_calls": 99, "minutes": 1.0, "tokens": 10}),
                worker_id="w1",
                claim_token=c["claim_token"],
                evidence_items=[
                    {"kind": "response", "content_text": "resp"},
                    {"kind": "negative_control", "content_text": "neg"},
                    {"kind": "log", "content_text": "trace"},
                ])
        assert over_exc.value.details["remaining_budget"]["tool_calls"] == 5
        assert store.events_by_type("harness.evidence_recorded") == []
        assert adapter.leases.assert_held(
            "harness:run-1:intent-1", c["claim_token"])

        # 2. Missing evidence_required kind ("log") fails atomically BEFORE storing blobs.
        with pytest.raises(HarnessError, match="evidence_required"):
            adapter.complete_intent(
                _result(status="confirmed",
                        usage={"tool_calls": 2, "minutes": 1.0, "tokens": 10}),
                worker_id="w1",
                claim_token=c["claim_token"],
                evidence_items=[
                    {"kind": "response", "content_text": "resp"},
                    {"kind": "negative_control", "content_text": "neg"},
                ])
        assert store.events_by_type("harness.evidence_recorded") == []
        assert adapter.leases.assert_held(
            "harness:run-1:intent-1", c["claim_token"])

        # 3. Valid complete_intent stores evidence, wires refs, submits, and releases lease.
        done = adapter.complete_intent(
            _result(
                status="confirmed",
                summary="Confirmed with all required evidence",
                coverage_delta=[{
                    "host": "127.0.0.1", "method": "GET",
                    "path": "/api/item/2", "test_class": "access_control",
                    "status": "finding",
                }],
                usage={"tool_calls": 3, "minutes": 1.5, "tokens": 120},
            ),
            worker_id="w1",
            claim_token=c["claim_token"],
            evidence_items=[
                {"kind": "response", "content_text": "HTTP 200 bob-leak"},
                {"kind": "negative_control", "content_text": "HTTP 403 denied"},
                {"kind": "log",
                 "content_base64": base64.b64encode(b"audit log").decode()},
            ])
        assert done["status"] == "confirmed"
        assert done["lease_released"] is True
        assert len(done["recorded_evidence"]) == 3
        assert done["remaining_budget"]["tool_calls"] == 2
        assert adapter.leases.get("harness:run-1:intent-1") is None
        assert len(done["result"]["evidence_refs"]) == 2
        assert done["result"]["negative_control_ref"].startswith("sha256:")

        # Idempotent replay after lease release succeeds cleanly.
        replay = adapter.complete_intent(
            _result(
                status="confirmed",
                summary="Confirmed with all required evidence",
                coverage_delta=[{
                    "host": "127.0.0.1", "method": "GET",
                    "path": "/api/item/2", "test_class": "access_control",
                    "status": "finding",
                }],
                usage={"tool_calls": 3, "minutes": 1.5, "tokens": 120},
            ),
            worker_id="w1",
            claim_token=c["claim_token"],
            evidence_items=[
                {"kind": "response", "content_text": "HTTP 200 bob-leak"},
                {"kind": "negative_control", "content_text": "HTTP 403 denied"},
                {"kind": "log",
                 "content_base64": base64.b64encode(b"audit log").decode()},
            ])
        assert replay["idempotent_replay"] is True

        # 4. Rejected result emits missing_evidence_required advisory.
        adapter.add_intent(_packet(
            intent_id="intent-2",
            evidence_required=["response", "negative_control"]))
        c2 = adapter.claim(run_id="run-1", intent_id="intent-2",
                           worker_id="w1", idempotency_key="claim-key-0002")
        ev_only = adapter.record_evidence(
            run_id="run-1", intent_id="intent-2", worker_id="w1",
            claim_token=c2["claim_token"], content=b"404 not found",
            kind="response", idempotency_key="ev-int2-resp")
        rej = adapter.submit_result(
            _result(intent_id="intent-2", idempotency_key="res-int2-rej",
                    status="rejected", evidence_refs=[ev_only["evidence_ref"]]),
            worker_id="w1", claim_token=c2["claim_token"])
        assert rej["missing_evidence_required"] == ["negative_control"]

        # 5. submit_result confirmed fails if required kind is recorded on intent
        #    but NOT linked in evidence_refs/negative_control_ref.
        adapter.add_intent(_packet(
            intent_id="intent-3",
            evidence_required=["response", "negative_control", "log"]))
        c3 = adapter.claim(run_id="run-1", intent_id="intent-3",
                           worker_id="w1", idempotency_key="claim-key-0003")
        r3 = adapter.record_evidence(
            run_id="run-1", intent_id="intent-3", worker_id="w1",
            claim_token=c3["claim_token"], content=b"resp",
            kind="response", idempotency_key="ev-int3-resp")
        n3 = adapter.record_evidence(
            run_id="run-1", intent_id="intent-3", worker_id="w1",
            claim_token=c3["claim_token"], content=b"neg",
            kind="negative_control", idempotency_key="ev-int3-neg")
        # Record log on intent, but omit it from evidence_refs.
        adapter.record_evidence(
            run_id="run-1", intent_id="intent-3", worker_id="w1",
            claim_token=c3["claim_token"], content=b"log",
            kind="log", idempotency_key="ev-int3-log")
        with pytest.raises(HarnessError, match="log"):
            adapter.submit_result(
                _result(intent_id="intent-3", idempotency_key="res-int3-fail",
                        status="confirmed",
                        evidence_refs=[r3["evidence_ref"]],
                        negative_control_ref=n3["evidence_ref"]),
                worker_id="w1", claim_token=c3["claim_token"])
    finally:
        store.close()


def test_leads_and_blockers_promotion_redaction_and_bounding(tmp_path, monkeypatch):
    secret = "super-secret-env-token-98765"
    monkeypatch.setenv("TEST_HARNESS_API_TOKEN", secret)
    adapter, store = _make_harness(tmp_path)
    try:
        adapter.add_intent(_packet(intent_id="intent-2"))
        c1 = adapter.claim(run_id="run-1", intent_id="intent-1",
                           worker_id="w1", idempotency_key="claim-key-1")
        with pytest.raises(HarnessError, match="severity_hint"):
            adapter.submit_result(
                _result(status="blocked", blockers=["missing mfa"],
                        leads=[{"title": "L", "summary": "S",
                                "severity_hint": "urgent"}]),
                worker_id="w1", claim_token=c1["claim_token"])

        blocked_res = adapter.submit_result(
            _result(
                status="blocked",
                blockers=["Need MFA code", f"header Bearer {secret}"],
                leads=[{
                    "title": "X" * 300,
                    "category": "auth_bypass",
                    "severity_hint": "high",
                    "summary": f"Exposed reset token Bearer {secret}",
                    "next_step": "Re-test with second MFA user",
                }],
            ),
            worker_id="w1", claim_token=c1["claim_token"])
        lead_out = blocked_res["result"]["leads"][0]
        assert len(lead_out["title"]) == 200
        assert secret not in json.dumps(blocked_res)
        assert "[REDACTED]" in lead_out["summary"]

        # Reopen blocked intent; lead remains surfaced at top level of status!
        adapter.reopen(run_id="run-1", intent_id="intent-1",
                       reason="got mfa", idempotency_key="reopen-int1-1")
        st_after_reopen = adapter.status("run-1")
        assert st_after_reopen["leads_count"] == 1
        assert st_after_reopen["leads"][0]["intent_id"] == "intent-1"

        # Leave intent-2 held/blocked too and check blockers_summary.
        c2 = adapter.claim(run_id="run-1", intent_id="intent-2",
                           worker_id="w1", idempotency_key="claim-key-2")
        adapter.submit_result(
            _result(
                intent_id="intent-2", idempotency_key="res-int2-held",
                status="held",
                blockers=["Rate limit triggered", "Need secondary account"],
                leads=[{"title": "Verbose stacktrace",
                        "summary": "Stacktrace exposes internal path",
                        "severity_hint": "low"}],
            ),
            worker_id="w1", claim_token=c2["claim_token"])

        st = adapter.status("run-1")
        assert st["leads_count"] == 2
        assert len(st["leads"]) == 2
        assert st["blockers_summary"]["blocked_intents"] == 1
        assert st["blockers_summary"]["total_blockers"] == 2
        assert "Rate limit triggered" in st["blockers_summary"]["unique_blockers"]
        assert secret not in json.dumps(st)

        rep_md = adapter.export_report("run-1", format="markdown")
        assert len(rep_md["leads"]) == 2
        assert rep_md["blockers_summary"]["blocked_intents"] == 1
        assert "Verbose stacktrace" in rep_md["markdown"]
        assert secret not in rep_md["markdown"]
    finally:
        store.close()


def test_list_runs_get_evidence_export_report_and_bundle(
    tmp_path, lab_url, monkeypatch
):
    secret = "harness-export-secret-xyz789"
    monkeypatch.setenv("EXPORT_TEST_SECRET", secret)
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="127.0.0.1",
                           scope=["127.0.0.1/api"])
        adapter.create_run(run_id="run-2", target="127.0.0.1",
                           scope=["127.0.0.1/api"])
        adapter.add_intent(_packet(run_id="run-1", intent_id="intent-1"))
        adapter.add_intent(_packet(run_id="run-2", intent_id="intent-1"))

        c1 = adapter.claim(run_id="run-1", intent_id="intent-1",
                           worker_id="w1", idempotency_key="claim-r1-0001")
        c2 = adapter.claim(run_id="run-2", intent_id="intent-1",
                           worker_id="w1", idempotency_key="claim-r2-0001")

        obs = adapter.observe_http(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=c1["claim_token"], url=f"{lab_url}/api/item/2",
            headers={"Authorization": f"Bearer {secret}"},
            identity_label="alice")
        neg = adapter.observe_http(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=c1["claim_token"], url=f"{lab_url}/api/item/1",
            kind="negative_control",
            headers={"Authorization": "Bearer charlie-secret"},
            identity_label="charlie")
        long_obs = adapter.observe_http(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=c1["claim_token"], url=f"{lab_url}/api/long",
            kind="log")
        bin_ev = adapter.record_evidence(
            run_id="run-1", intent_id="intent-1", worker_id="w1",
            claim_token=c1["claim_token"], content=b"\x89PNG\r\n\x1a\n\xff",
            kind="screenshot", media_type="image/png",
            idempotency_key="ev-bin-shot-1")

        r2_ev = adapter.record_evidence(
            run_id="run-2", intent_id="intent-1", worker_id="w1",
            claim_token=c2["claim_token"], content=b"run-2-only",
            kind="response", idempotency_key="ev-r2-only-1")

        adapter.submit_result(
            _result(
                run_id="run-1", intent_id="intent-1",
                idempotency_key="res-r1-conf",
                status="confirmed",
                summary="Confirmed cross-owner IDOR",
                evidence_refs=[obs["evidence_ref"]],
                negative_control_ref=neg["evidence_ref"],
                coverage_delta=[{
                    "host": "127.0.0.1", "method": "GET",
                    "path": "/api/item/2", "test_class": "access_control",
                    "status": "finding",
                }],
                leads=[{
                    "title": "Admin debug header noticed",
                    "summary": "Server leaked debug metadata",
                    "category": "misconfig",
                    "severity_hint": "low",
                    "evidence_ref": long_obs["evidence_ref"],
                }],
            ),
            worker_id="w1", claim_token=c1["claim_token"])
        adapter.record_finding(
            run_id="run-1", intent_id="intent-1",
            idempotency_key="find-r1-0001",
            finding={
                "finding_id": "f-idor-1",
                "title": "IDOR on /api/item/2",
                "severity": "high",
                "description": "Alice read Bob's secret_note",
                "verification_method": "LASR observe_http cross-identity",
                "evidence_ref": obs["evidence_ref"],
                "evidence_quote": "bob-leak-42",
                "negative_control_ref": neg["evidence_ref"],
                "proof_level": 3,
                "caller_privilege": "user",
                "upstream_verified": True,
                "stubbed_components": [],
            })

        # list_runs returns both runs with accurate metrics.
        listed = adapter.list_runs()
        assert listed["count"] == 2
        by_run = {r["run_id"]: r for r in listed["runs"]}
        assert by_run["run-1"]["findings_confirmed"] == 1
        assert by_run["run-1"]["leads_count"] == 1
        assert by_run["run-1"]["measured_observations"] == 3
        assert by_run["run-1"]["scope_count"] == 1
        assert by_run["run-2"]["counts"] == {"running": 1}

        # get_evidence: unwraps body, pages, checks binary, enforces run membership.
        ev_unwrapped = adapter.get_evidence("run-1", obs["evidence_ref"])
        assert ev_unwrapped["_untrusted"] is True
        assert ev_unwrapped["sha256_verified"] is True
        assert ev_unwrapped["unwrapped_body"] is True
        assert ev_unwrapped["content_text"] == '{"owner":"bob","secret_note":"bob-leak-42"}'
        assert ev_unwrapped["observation_meta"]["auth_fingerprints"]["authorization"].startswith("fp:")

        ev_raw = adapter.get_evidence(
            "run-1", obs["evidence_ref"], unwrap_body=False)
        assert ev_raw["unwrapped_body"] is False
        assert '"source": "http_observation"' in ev_raw["content_text"]

        page1 = adapter.get_evidence(
            "run-1", long_obs["evidence_ref"], offset=0, max_bytes=100)
        assert page1["content_text"] == "A" * 100
        assert page1["has_more"] is True
        assert page1["next_offset"] == 100
        page2 = adapter.get_evidence(
            "run-1", long_obs["evidence_ref"], offset=100, max_bytes=100)
        assert page2["content_text"] == "B" * 100
        assert page2["has_more"] is False
        assert page2["next_offset"] is None

        bin_read = adapter.get_evidence("run-1", bin_ev["evidence_ref"])
        assert bin_read["content_text"] is None
        assert base64.b64decode(bin_read["content_base64"]) == b"\x89PNG\r\n\x1a\n\xff"

        with pytest.raises(HarnessError, match="does not belong"):
            adapter.get_evidence("run-1", r2_ev["evidence_ref"])

        # export_report in json, markdown, sarif
        rep_json = adapter.export_report("run-1", format="json")
        assert rep_json["report"]["findings_summary"]["confirmed"] == 1
        assert rep_json["leads_count"] == 1
        assert rep_json["scope_hash"]
        assert rep_json["runtime_build"]["lasr_version"]

        rep_md = adapter.export_report("run-1", format="markdown")
        assert "# LASR Harness Report: run-1" in rep_md["markdown"]
        assert "IDOR on /api/item/2" in rep_md["markdown"]
        assert "Admin debug header noticed" in rep_md["markdown"]
        assert secret not in rep_md["markdown"]

        rep_sarif = adapter.export_report("run-1", format="sarif")
        sarif = rep_sarif["sarif"]
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 1
        assert sarif["runs"][0]["properties"]["lasr"]["leads_count"] == 1

        # export_bundle: self-verifying, zero secrets, zero claim tokens, fp: preserved.
        bundle = adapter.export_bundle("run-1")
        assert bundle["bundle_kind"] == "lasr.harness-audit-bundle"
        assert bundle["integrity"]["all_evidence_verified"] is True
        assert bundle["integrity"]["ledger_chain_valid"] is True
        body_for_hash = {k: v for k, v in bundle.items() if k != "integrity"}
        recomputed = hashlib.sha256(
            _canonical(body_for_hash).encode("utf-8")).hexdigest()
        assert bundle["integrity"]["bundle_sha256"] == recomputed

        bundle_text = json.dumps(bundle)
        assert c1["claim_token"] not in bundle_text
        assert secret not in bundle_text
        assert "charlie-secret" not in bundle_text
        assert "super-secret-cookie-val" not in bundle_text
        assert "fp:" in bundle_text
        assert len(bundle["evidence_manifest"]) == 4
    finally:
        store.close()


def test_mcp_new_tools_bindings_coordinator_and_framing(tmp_path, lab_url):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(run_id="run-1", target="127.0.0.1",
                           scope=["127.0.0.1/api"])
        adapter.create_run(run_id="run-2", target="127.0.0.1",
                           scope=["127.0.0.1/api"])
        adapter.add_intent(_packet(run_id="run-1", intent_id="intent-1"))
        adapter.add_intent(_packet(run_id="run-2", intent_id="intent-1"))

        expected_new = {
            "release_claim", "complete_intent", "list_runs",
            "get_evidence", "export_report", "export_bundle",
        }
        assert expected_new <= {tool["name"] for tool in TOOLS}
        assert "reopen" in COORDINATOR_TOOLS

        server = HarnessMCPServer(adapter, coordinator_token="coord-secret")

        def call(name, arguments):
            res = server.handle({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            })
            return res["result"]

        c = call("claim", {
            "run_id": "run-1", "intent_id": "intent-1",
            "worker_id": "w1", "idempotency_key": "mcp-claim-0001",
        })["structuredContent"]
        tok = c["claim_token"]

        # Budget error via complete_intent exposes remaining_budget in structuredContent.
        over = call("complete_intent", {
            "packet": _result(usage={"tool_calls": 50}),
            "worker_id": "w1",
            "claim_token": tok,
        })
        assert over["isError"] is True
        assert over["structuredContent"]["remaining_budget"]["tool_calls"] == 10
        assert over["structuredContent"]["details"]["projected_remaining_budget"]["over_budget"] is True

        # reopen(force=True) enforces coordinator_token.
        denied_reopen = call("reopen", {
            "run_id": "run-1", "intent_id": "intent-1",
            "reason": "unstick", "idempotency_key": "mcp-reopen-0001",
            "force": True,
        })
        assert denied_reopen["structuredContent"]["error"] == "coordinator_auth"

        # complete_intent with inline evidence succeeds.
        comp = call("complete_intent", {
            "packet": _result(
                status="confirmed",
                summary="MCP atomic completion",
                leads=[{"title": "MCP lead", "summary": "Discovered via MCP"}],
            ),
            "worker_id": "w1",
            "claim_token": tok,
            "evidence_items": [
                {"kind": "response", "content_text": "response-payload"},
                {"kind": "negative_control", "content_text": "neg-payload"},
            ],
        })
        assert comp["isError"] is False
        assert comp["structuredContent"]["lease_released"] is True
        ev_ref = comp["structuredContent"]["result"]["evidence_refs"][0]

        # get_evidence is nonce-framed in MCP text output!
        ev_res = call("get_evidence", {"run_id": "run-1", "evidence_ref": ev_ref})
        assert ev_res["isError"] is False
        framed = parse_frame(ev_res["content"][0]["text"])
        assert framed is not None
        assert framed["tool"] == "harness_get_evidence"
        assert json.loads(framed["inner"])["content_text"] == "response-payload"

        # Bound server restricts release_claim, complete_intent, get_evidence, export_*, list_runs.
        bound = HarnessMCPServer(
            adapter, coordinator_token="coord-secret",
            bound_run="run-1", bound_intent="intent-1", bound_worker="w1")
        b_list = bound.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "list_runs", "arguments": {}},
        })["result"]["structuredContent"]
        assert b_list["count"] == 1
        assert b_list["runs"][0]["run_id"] == "run-1"

        b_cross = bound.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "export_report",
                       "arguments": {"run_id": "run-2"}},
        })["result"]["structuredContent"]
        assert b_cross["error"] == "scope"

        b_worker = bound.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "release_claim", "arguments": {
                "run_id": "run-1", "intent_id": "intent-1",
                "worker_id": "w2", "claim_token": "x",
            }},
        })["result"]["structuredContent"]
        assert b_worker["error"] == "scope"
    finally:
        store.close()


def _cli(tmp_path, *args):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run(
        [sys.executable, "-m", "lasr.cli", "harness", *args],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)


def test_cli_v3_commands_end_to_end(tmp_path):
    db = str(tmp_path / "lasr.db")
    assert _cli(tmp_path, "create-run", "--db", db, "--run-id", "run-1",
                "--target", "127.0.0.1", "--scope", "127.0.0.1/api").returncode == 0
    pkt = tmp_path / "pkt.json"
    pkt.write_text(json.dumps(_packet()), encoding="utf-8")
    assert _cli(tmp_path, "add-intent", "--db", db,
                "--packet", str(pkt)).returncode == 0

    c1 = json.loads(_cli(
        tmp_path, "claim", "--db", db, "--run-id", "run-1",
        "--intent-id", "intent-1", "--worker-id", "w1",
        "--idempotency-key", "cli-claim-1").stdout)
    assert c1["remaining_budget"]["tool_calls"] == 10

    rel = _cli(tmp_path, "release-claim", "--db", db, "--run-id", "run-1",
               "--intent-id", "intent-1", "--worker-id", "w1",
               "--claim-token", c1["claim_token"], "--reason", "handoff")
    assert rel.returncode == 0, rel.stdout
    assert json.loads(rel.stdout)["released"] is True

    c2 = json.loads(_cli(
        tmp_path, "claim", "--db", db, "--run-id", "run-1",
        "--intent-id", "intent-1", "--worker-id", "w2",
        "--idempotency-key", "cli-claim-2").stdout)

    reopen_force = _cli(
        tmp_path, "reopen", "--db", db, "--run-id", "run-1",
        "--intent-id", "intent-1", "--reason", "cli force unstick",
        "--idempotency-key", "cli-reopen-force", "--force")
    assert reopen_force.returncode == 0, reopen_force.stdout
    assert json.loads(reopen_force.stdout)["forced"] is True

    c3 = json.loads(_cli(
        tmp_path, "claim", "--db", db, "--run-id", "run-1",
        "--intent-id", "intent-1", "--worker-id", "w3",
        "--idempotency-key", "cli-claim-3").stdout)
    assert c3["attempt"] == 3
    assert c2["claim_token"] != c3["claim_token"]

    res_file = tmp_path / "res.json"
    res_file.write_text(json.dumps(_result(
        status="confirmed",
        leads=[{"title": "CLI Lead", "summary": "Found during CLI test"}],
    )), encoding="utf-8")
    ev_items = json.dumps([
        {"kind": "response", "content_text": "cli-response-body"},
        {"kind": "negative_control", "content_text": "cli-neg-body"},
    ])
    comp = _cli(tmp_path, "complete-intent", "--db", db,
                "--result", str(res_file), "--worker-id", "w3",
                "--claim-token", c3["claim_token"],
                "--evidence-items-json", ev_items)
    assert comp.returncode == 0, comp.stdout
    comp_data = json.loads(comp.stdout)
    ev_ref = comp_data["result"]["evidence_refs"][0]

    runs = _cli(tmp_path, "list-runs", "--db", db)
    assert runs.returncode == 0, runs.stdout
    assert json.loads(runs.stdout)["count"] == 1

    ev = _cli(tmp_path, "get-evidence", "--db", db, "--run-id", "run-1",
              "--evidence-ref", ev_ref, "--offset", "4", "--max-bytes", "8")
    assert ev.returncode == 0, ev.stdout
    assert json.loads(ev.stdout)["content_text"] == "response"

    rep_path = tmp_path / "report.md"
    rep = _cli(tmp_path, "export-report", "--db", db, "--run-id", "run-1",
               "--format", "markdown", "--out", str(rep_path))
    assert rep.returncode == 0, rep.stdout
    assert rep_path.is_file()
    assert rep_path.stat().st_mode & 0o077 == 0
    assert "CLI Lead" in rep_path.read_text(encoding="utf-8")

    bnd_path = tmp_path / "bundle.json"
    bnd = _cli(tmp_path, "export-bundle", "--db", db, "--run-id", "run-1",
               "--out", str(bnd_path))
    assert bnd.returncode == 0, bnd.stdout
    assert bnd_path.is_file()
    assert bnd_path.stat().st_mode & 0o077 == 0
    assert json.loads(bnd_path.read_text(encoding="utf-8"))["integrity"]["all_evidence_verified"] is True


def test_mcp_campaign_and_research_knowledge_integration(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(
            adapter, coordinator_token="coord-secret-token-1234",
            allowed_scopes=["*.example.test"])

        # Campaign creation requires coordinator_token and enforces allowed_scopes.
        denied = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_campaign", "arguments": {
                "campaign_id": "camp-1",
                "targets": ["api.example.test"],
            }},
        })["result"]["structuredContent"]
        assert denied["ok"] is False and denied["error"] == "coordinator_auth"

        oos = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "create_campaign", "arguments": {
                "campaign_id": "camp-oos",
                "targets": ["evil.other.test"],
                "coordinator_token": "coord-secret-token-1234",
            }},
        })["result"]["structuredContent"]
        assert oos["ok"] is False and oos["error"] == "scope"

        created = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "create_campaign", "arguments": {
                "campaign_id": "camp-1",
                "targets": [
                    {"host": "pay.example.test", "signals": {"payment": True, "auth": True}},
                    {"host": "api.example.test", "signals": {"graphql": True}},
                ],
                "templates": ["recon_surface", "authz_idor"],
                "coordinator_token": "coord-secret-token-1234",
            }},
        })["result"]["structuredContent"]
        assert created["ok"] is True
        assert created["campaign_id"] == "camp-1"
        assert created["runs"]
        assert sum(len(r["intents"]) for r in created["runs"]) >= 4

        cst = server.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "campaign_status", "arguments": {
                "campaign_id": "camp-1",
            }},
        })["result"]["structuredContent"]
        assert cst["ok"] is True
        assert cst["campaign_id"] == "camp-1"

        # research_knowledge offline hits bundled packs and nonce-frames untrusted text.
        res = server.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "research_knowledge", "arguments": {
                "query": "oauth redirect pkce", "allow_online": False, "limit": 5,
            }},
        })["result"]
        assert res["structuredContent"]["ok"] is True
        assert res["structuredContent"]["_untrusted"] is True
        assert res["structuredContent"]["results"]
        assert parse_frame(res["content"][0]["text"]) is not None
    finally:
        store.close()
