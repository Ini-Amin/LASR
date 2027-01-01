"""v0.8.3: adversarial/regression coverage for web/gate/evidence boundary.

Adds UNIT probes for audit areas untested by earlier suites:
- WEB-1: dashboard _check_origin always closes the socket on a reject.
- HARNESS-4: claim replay never returns the live fencing token to a caller
  outside the recorded lease.
- SCAN-1: malicious .git/config fsmonitor/hook is never executed.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from lasr.dashboard import _Handler
from lasr.git_adapter import GitRevisionAdapter
from lasr.harness import HarnessAdapter
from lasr.store import EventStore
from lasr.tools import HuntScope


def _handler_with_headers(headers: dict[str, str]) -> _Handler:
    handler = _Handler.__new__(_Handler)
    handler.headers = headers
    handler.server = SimpleNamespace(
        dashboard=SimpleNamespace(port=8787, auth_token=""))
    return handler


def test_dashboard_origin_reject_closes_connection(monkeypatch) -> None:
    handler = _handler_with_headers({
        "Host": "evil.example",
        "Origin": "http://evil.example",
    })
    handler.close_connection = False
    captured: dict[str, Any] = {}

    def fake_reject(status: int, payload: dict[str, Any]) -> None:
        handler.close_connection = True
        captured["status"] = status
        captured["payload"] = payload

    monkeypatch.setattr(handler, "_reject", fake_reject)
    ok = handler._check_origin(mutating=True)
    assert ok is False
    assert handler.close_connection is True
    assert captured["status"] == 403


def test_dashboard_origin_allows_same_loopback_host(monkeypatch) -> None:
    handler = _handler_with_headers({"Host": "127.0.0.1:8787"})
    handler.close_connection = False
    ok = handler._check_origin(mutating=False)
    assert ok is True
    assert handler.close_connection is False


# -- claim replay fencing token must stay with its owner ----------------------
def _intent(adapter: HarnessAdapter, run_id: str) -> None:
    adapter.add_intent({
        "schema_version": "0.1.0", "run_id": run_id, "intent_id": "intent-1",
        "idempotency_key": "task-v083-1", "target": "https://app.example.test",
        "scope": ["app.example.test"], "objective": "claim replay",
        "constraints": [], "budget": {"tool_calls": 10, "minutes": 5},
        "evidence_required": ["response"], "lease_seconds": 120,
    })


def test_claim_replay_never_returns_token_to_outsider(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(run_id="r1", target="https://app.example.test",
                           scope=["app.example.test"])
        _intent(adapter, "r1")
        first = adapter.claim(run_id="r1", intent_id="intent-1",
                              worker_id="hunter",
                              idempotency_key="claim-v083-1")
        token = first["claim_token"]
        assert token and token != "[CACHED_SERVER_SIDE]"

        replay_same_owner = adapter.claim(
            run_id="r1", intent_id="intent-1", worker_id="hunter",
            idempotency_key="claim-v083-1", claim_token=token)
        assert replay_same_owner["claim_token"] == token

        # Same owner but wrong supplied secret never gets the live token back.
        wrong = adapter.claim(
            run_id="r1", intent_id="intent-1", worker_id="hunter",
            idempotency_key="claim-v083-1", claim_token="WRONG_SECRET")
        assert wrong["claim_token"] is None
        assert "WRONG_SECRET" not in json.dumps(wrong, default=str)
    finally:
        adapter.close()
        store.close()


def test_claim_payload_mismatch_is_conflict(tmp_path: Path) -> None:
    from lasr.store import IdempotencyConflict

    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(run_id="r1", target="https://app.example.test",
                           scope=["app.example.test"])
        _intent(adapter, "r1")
        adapter.claim(run_id="r1", intent_id="intent-1", worker_id="hunter",
                      idempotency_key="claim-v083-2")
        with pytest.raises(IdempotencyConflict):
            adapter.claim(run_id="r1", intent_id="intent-1",
                          worker_id="another-worker",
                          idempotency_key="claim-v083-2")
    finally:
        adapter.close()
        store.close()


# -- git fsmonitor config is inert --------------------------------------------
def test_git_ignores_fsmonitor_and_hook_paths(monkeypatch, tmp_path: Path) -> None:
    calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_run(argv: Any, **kwargs: Any) -> subprocess.CompletedProcess:
        calls.append((list(argv), kwargs.get("env") or {}))
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout=b"ok",
                                           stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    repo = tmp_path / "repo"
    repo.mkdir()
    GitRevisionAdapter._git(repo, "status")
    assert calls
    argv, env = calls[0]
    assert "core.fsmonitor=false" in argv
    assert "core.hooksPath=/dev/null" in argv
    assert env.get("GIT_CONFIG_COUNT") == "0"
    assert env.get("GIT_CONFIG_GLOBAL") == os.devnull
    assert env.get("GIT_CONFIG_NOSYSTEM") == "1"
