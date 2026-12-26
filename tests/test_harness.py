"""Phase 0 harness adapter tests (event-sourced, lease-fenced)."""
from __future__ import annotations

import json
import multiprocessing
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lasr.coverage import analyze_hunt
from lasr.harness import (HarnessAdapter, HarnessConflict, HarnessError,
                          HarnessScopeError)
from lasr.leases import LeaseConflict
from lasr.store import EventStore, IdempotencyConflict

ROOT = Path(__file__).resolve().parents[1]


class FakeClock:
    def __init__(self, now: float = 1000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


def packet(intent_id: str = "intent-1", **overrides):
    data = {
        "schema_version": "0.1.0", "run_id": "run-1",
        "intent_id": intent_id,
        "idempotency_key": f"task-{intent_id}-key",
        "target": "example.invalid",
        "scope": ["api.example.invalid/objects"],
        "objective": "Check owner access control on synthetic objects",
        "constraints": ["synthetic only"],
        "budget": {"tool_calls": 10, "minutes": 10, "tokens": 1000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 60,
    }
    data.update(overrides)
    return data


def result(intent_id: str = "intent-1", **overrides):
    data = {
        "schema_version": "0.1.0", "run_id": "run-1",
        "intent_id": intent_id,
        "idempotency_key": f"result-{intent_id}-key",
        "status": "held", "summary": "candidate outcome",
        "evidence_refs": [], "negative_control_ref": None,
        "coverage_delta": [], "blockers": ["needs coordinator decision"],
        "next_intent": None,
        "usage": {"tool_calls": 1, "minutes": 1, "tokens": 10},
    }
    data.update(overrides)
    return data


@pytest.fixture()
def harness(tmp_path):
    clock = FakeClock()
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store, clock=clock)
    adapter.create_run(run_id="run-1", target="example.invalid",
                       scope=["example.invalid", "*.example.invalid"])
    yield adapter, store, clock
    store.close()


def claim(adapter, intent_id="intent-1", worker="worker-1", key=None,
          claim_token=None):
    return adapter.claim(run_id="run-1", intent_id=intent_id,
                         worker_id=worker,
                         idempotency_key=key or f"claim-{intent_id}-{worker}",
                         claim_token=claim_token)


def test_scope_subset_and_widening_rejected(harness):
    adapter, _, _ = harness
    adapter.add_intent(packet())
    with pytest.raises(HarnessScopeError):
        adapter.add_intent(packet("intent-2", scope=["evil.invalid"]))
    with pytest.raises(HarnessScopeError):
        adapter.add_intent(packet("intent-3", scope=["*.invalid"]))
    with pytest.raises(HarnessScopeError):
        adapter.add_intent(packet(
            "intent-4", scope=["api.example.invalid/../admin"]))
    # Recreating the run with a wider scope conflicts: scope is frozen.
    with pytest.raises(IdempotencyConflict):
        adapter.create_run(run_id="run-1", target="example.invalid",
                           scope=["example.invalid", "evil.invalid"])
    replay = adapter.create_run(
        run_id="run-1", target="example.invalid",
        scope=["*.example.invalid", "example.invalid"])
    assert replay["scope_hash"]


def test_claim_idempotent_replay_and_conflict(harness):
    adapter, _, _ = harness
    adapter.add_intent(packet())
    first = claim(adapter)
    replay = claim(adapter, claim_token=first["claim_token"])
    assert replay["idempotent_replay"] is True
    assert replay["claim_token"] == first["claim_token"]
    assert replay["attempt"] == 1
    unauthenticated = claim(adapter)
    assert unauthenticated["claim_token"] is None
    assert unauthenticated["lease_active"] is False
    with pytest.raises(IdempotencyConflict):
        adapter.claim(run_id="run-1", intent_id="intent-1",
                      worker_id="worker-2",
                      idempotency_key="claim-intent-1-worker-1")
    with pytest.raises((HarnessConflict, LeaseConflict)):
        claim(adapter, worker="worker-2", key="claim-other-worker")


def _race_claim(db_path: str, worker: str, barrier, queue) -> None:
    store = EventStore(db_path)
    adapter = HarnessAdapter(store, clock=lambda: 1000.0)
    barrier.wait()
    try:
        outcome = adapter.claim(
            run_id="run-1", intent_id="intent-1", worker_id=worker,
            idempotency_key=f"race-claim-{worker}")
        queue.put(("ok", outcome["attempt"]))
    except Exception as exc:  # noqa: BLE001 - outcome is the assertion
        queue.put(("conflict", type(exc).__name__))
    finally:
        store.close()


def test_atomic_claim_race_across_processes(tmp_path):
    db_path = tmp_path / "lasr.db"
    store = EventStore(db_path)
    adapter = HarnessAdapter(store, clock=lambda: 1000.0)
    adapter.create_run(run_id="run-1", target="example.invalid",
                       scope=["example.invalid", "*.example.invalid"])
    adapter.add_intent(packet())
    store.close()
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(4)
    queue = ctx.Queue()
    procs = [ctx.Process(target=_race_claim,
                         args=(str(db_path), f"racer-{index}", barrier, queue))
             for index in range(4)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=20)
        assert proc.exitcode == 0
    outcomes = [queue.get(timeout=5) for _ in procs]
    assert sum(1 for kind, _ in outcomes if kind == "ok") == 1
    assert sum(1 for kind, _ in outcomes if kind == "conflict") == 3


def test_lease_expiry_fencing_and_partial_evidence_survives(harness):
    adapter, _, clock = harness
    adapter.add_intent(packet())
    first = claim(adapter)
    evidence = adapter.record_evidence(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=first["claim_token"], content=b"partial observation",
        kind="response", idempotency_key="evidence-partial-1")
    clock.now += 61
    assert adapter.status("run-1")["intents"][0]["status"] == "pending"
    second = claim(adapter, worker="worker-2", key="claim-second-attempt")
    assert second["attempt"] == 2
    # Old worker is fenced out after takeover.
    with pytest.raises(LeaseConflict):
        adapter.heartbeat(
            run_id="run-1", intent_id="intent-1", worker_id="worker-1",
            claim_token=first["claim_token"],
            idempotency_key="heartbeat-stale-worker")
    with pytest.raises(LeaseConflict):
        adapter.submit_result(
            result(), worker_id="worker-1",
            claim_token=first["claim_token"])
    status = adapter.status("run-1")
    refs = [item["evidence_ref"]
            for item in status["intents"][0]["evidence"]]
    assert evidence["evidence_ref"] in refs


def test_confirmed_gate_and_finding_gate(harness):
    adapter, store, _ = harness
    adapter.add_intent(packet())
    held_claim = claim(adapter)
    with pytest.raises(HarnessError, match="evidence_refs"):
        adapter.submit_result(
            result(status="confirmed", blockers=[]),
            worker_id="worker-1", claim_token=held_claim["claim_token"])
    evidence = adapter.record_evidence(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=held_claim["claim_token"],
        content=b"synthetic response: owner bypass observed",
        kind="response", idempotency_key="evidence-confirmed-1")
    with pytest.raises(HarnessError, match="negative_control"):
        adapter.submit_result(
            result(status="confirmed", blockers=[],
                   evidence_refs=[evidence["evidence_ref"]]),
            worker_id="worker-1", claim_token=held_claim["claim_token"])
    negative = adapter.record_evidence(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=held_claim["claim_token"],
        content=b"synthetic negative control: denied",
        kind="negative_control", idempotency_key="evidence-negative-1")
    # Bare digest refs normalize to sha256: form.
    outcome = adapter.submit_result(
        result(status="confirmed", blockers=[],
               evidence_refs=[evidence["sha256"]],
               negative_control_ref=negative["evidence_ref"],
               coverage_delta=[{
                   "host": "api.example.invalid", "method": "GET",
                   "path": "/objects/1", "test_class": "access_control",
                   "status": "finding"}]),
        worker_id="worker-1", claim_token=held_claim["claim_token"])
    assert outcome["status"] == "confirmed"
    # Confirmed outcome is not a confirmed LASR finding: worker evidence
    # provenance is agent-controlled, so the finding gate holds it.
    finding = adapter.record_finding(
        run_id="run-1", intent_id="intent-1",
        idempotency_key="finding-intent-1",
        finding={
            "finding_id": "finding-1", "title": "Synthetic owner bypass",
            "severity": "medium", "description": "synthetic",
            "verification_method": "synthetic replay",
            "evidence_ref": evidence["evidence_ref"],
            "evidence_quote": "owner bypass observed", "proof_level": 3,
            "caller_privilege": "user", "upstream_verified": True,
            "stubbed_components": [],
            "negative_control_ref": negative["evidence_ref"],
        })
    assert finding["status"] == "held"
    assert "agent-controlled" in finding["held_reason"]
    assert store.evidence_provenance(evidence["sha256"])[0]["tool"] == \
        "harness_worker_evidence"
    # Coverage projection sees the structured entry.
    analysis = analyze_hunt(store, run_id="run-1")
    assert analysis.summary["matrix"]["finding"] == 1
    assert analysis.summary["exploration"]["intents"] == 1


def test_terminal_reopen_and_budget_across_attempts(harness):
    adapter, _, _ = harness
    adapter.add_intent(packet())
    first = claim(adapter)
    adapter.submit_result(
        result(usage={"tool_calls": 6, "minutes": 2, "tokens": 100}),
        worker_id="worker-1", claim_token=first["claim_token"])
    status = adapter.status("run-1")
    assert status["intents"][0]["status"] == "blocked"
    assert status["intents"][0]["outcome"] == "held"
    with pytest.raises(HarnessConflict):
        claim(adapter, worker="worker-2", key="claim-blocked-intent")
    adapter.reopen(run_id="run-1", intent_id="intent-1",
                   reason="coordinator supplied synthetic account",
                   idempotency_key="reopen-intent-1")
    second = claim(adapter, worker="worker-2", key="claim-after-reopen")
    assert second["attempt"] == 2
    # Budget accumulates across attempts: 6 + 5 exceeds tool_calls=10.
    with pytest.raises(HarnessConflict, match="budget"):
        adapter.heartbeat(
            run_id="run-1", intent_id="intent-1", worker_id="worker-2",
            claim_token=second["claim_token"],
            idempotency_key="heartbeat-over-budget",
            usage={"tool_calls": 5, "minutes": 1, "tokens": 10})
    adapter.heartbeat(
        run_id="run-1", intent_id="intent-1", worker_id="worker-2",
        claim_token=second["claim_token"],
        idempotency_key="heartbeat-within-budget",
        usage={"tool_calls": 4, "minutes": 1, "tokens": 10})
    adapter.submit_result(
        result(idempotency_key="result-intent-1-second",
               status="rejected", blockers=[],
               usage={"tool_calls": 4, "minutes": 1, "tokens": 10}),
        worker_id="worker-2", claim_token=second["claim_token"])
    status = adapter.status("run-1")
    assert status["intents"][0]["status"] == "done"
    assert status["intents"][0]["usage_total"]["tool_calls"] == 10
    with pytest.raises(HarnessConflict):
        adapter.reopen(run_id="run-1", intent_id="intent-1",
                       reason="terminal outcomes do not reopen",
                       idempotency_key="reopen-terminal-intent")


def test_result_idempotent_replay_and_conflict(harness):
    adapter, _, _ = harness
    adapter.add_intent(packet())
    held_claim = claim(adapter)
    first = adapter.submit_result(
        result(), worker_id="worker-1",
        claim_token=held_claim["claim_token"])
    replay = adapter.submit_result(
        result(), worker_id="worker-1",
        claim_token=held_claim["claim_token"])
    assert replay["idempotent_replay"] is True
    assert replay["attempt"] == first["attempt"]
    with pytest.raises(IdempotencyConflict):
        adapter.submit_result(
            result(summary="different payload"), worker_id="worker-1",
            claim_token=held_claim["claim_token"])


def test_projection_rebuild_from_events_only(harness, tmp_path):
    adapter, store, clock = harness
    adapter.add_intent(packet())
    held_claim = claim(adapter)
    adapter.record_evidence(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=held_claim["claim_token"], content=b"rebuild me",
        kind="log", idempotency_key="evidence-rebuild-1")
    before = adapter.status("run-1")
    # A fresh adapter over a fresh EventStore on the same file rebuilds
    # the same projection from events plus the lease overlay.
    store.close()
    reopened = EventStore(tmp_path / "lasr.db")
    try:
        after = HarnessAdapter(reopened, clock=clock).status("run-1")
    finally:
        reopened.close()
    assert after["counts"] == before["counts"]
    assert after["intents"][0]["evidence"] == before["intents"][0]["evidence"]
    assert after["scope_hash"] == before["scope_hash"]


def test_secret_redaction_in_evidence_and_events(harness, monkeypatch):
    adapter, store, _ = harness
    secret = "synthetic-secret-value-123456"
    monkeypatch.setenv("EXAMPLE_API_KEY", secret)
    adapter.add_intent(packet(objective=f"check {secret} handling"))
    held_claim = claim(adapter)
    evidence = adapter.record_evidence(
        run_id="run-1", intent_id="intent-1", worker_id="worker-1",
        claim_token=held_claim["claim_token"],
        content=f"response contained {secret}".encode(),
        kind="response", idempotency_key="evidence-secret-1")
    body = store.get_evidence(evidence["sha256"])
    assert secret.encode() not in body
    assert b"[REDACTED]" in body
    events_json = json.dumps(
        [event.payload for event in store.list_events(limit=1000)])
    assert secret not in events_json


def _cli(tmp_path, *args, stdin: str | None = None):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run(
        [sys.executable, "-m", "lasr.cli", "harness", *args],
        cwd=tmp_path, env=env, input=stdin, capture_output=True, text=True,
        timeout=30)


def test_cli_json_contract_and_exit_codes(tmp_path):
    db = str(tmp_path / "lasr.db")
    created = _cli(tmp_path, "create-run", "--db", db, "--run-id", "run-1",
                   "--target", "example.invalid",
                   "--scope", "example.invalid,*.example.invalid")
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout)["ok"] is True

    packet_path = tmp_path / "packet.json"
    packet_path.write_text(json.dumps(packet()), encoding="utf-8")
    added = _cli(tmp_path, "add-intent", "--db", db,
                 "--packet", str(packet_path))
    assert added.returncode == 0, added.stdout
    assert json.loads(added.stdout)["status"] == "pending"

    claimed = _cli(tmp_path, "claim", "--db", db, "--run-id", "run-1",
                   "--intent-id", "intent-1", "--worker-id", "worker-1",
                   "--idempotency-key", "claim-cli-intent-1")
    assert claimed.returncode == 0, claimed.stdout
    token = json.loads(claimed.stdout)["claim_token"]
    assert token

    conflict = _cli(tmp_path, "claim", "--db", db, "--run-id", "run-1",
                    "--intent-id", "intent-1", "--worker-id", "worker-2",
                    "--idempotency-key", "claim-cli-other")
    assert conflict.returncode == 3
    assert json.loads(conflict.stdout)["error"] == "conflict"

    lease_lost = _cli(
        tmp_path, "heartbeat", "--db", db, "--run-id", "run-1",
        "--intent-id", "intent-1", "--worker-id", "worker-1",
        "--claim-token", "wrong-token",
        "--idempotency-key", "heartbeat-cli-wrong")
    assert lease_lost.returncode == 4
    assert json.loads(lease_lost.stdout)["error"] == "lease_lost"

    widened = packet("intent-2", scope=["evil.invalid"])
    widened_path = tmp_path / "widened.json"
    widened_path.write_text(json.dumps(widened), encoding="utf-8")
    scope_error = _cli(tmp_path, "add-intent", "--db", db,
                       "--packet", str(widened_path))
    assert scope_error.returncode == 5
    assert json.loads(scope_error.stdout)["error"] == "scope"

    invalid = _cli(tmp_path, "status", "--db", db, "--run-id", "missing")
    assert invalid.returncode == 2
    assert json.loads(invalid.stdout)["error"] == "validation"

    status = _cli(tmp_path, "status", "--db", db, "--run-id", "run-1")
    assert status.returncode == 0
    payload = json.loads(status.stdout)
    assert payload["counts"] == {"running": 1}
    # Exactly one JSON object on stdout.
    assert status.stdout.strip().startswith("{")
    assert status.stdout.strip().endswith("}")
