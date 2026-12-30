"""Tests for kill switch, cross-hunt lessons, write-restore verifier, and access benchmark."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from lasr.access_benchmark import run_access_control_benchmark
from lasr.cli import build_parser
from lasr.harness import HarnessAdapter
from lasr.harness_mcp import HarnessMCPServer
from lasr.kill_switch import (
    KillSwitchActive,
    assert_not_killed,
    clear_kill_switch,
    cmd_kill_switch,
    engage_kill_switch,
    is_kill_switch_active,
)
from lasr.lessons import LessonStore, cmd_lessons
from lasr.network_guard import NetworkGuard
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.write_restore_verifier import verify_write_restore


def test_kill_switch_halts_harness_http_shell_and_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    kill_file = tmp_path / "KILL"
    monkeypatch.setenv("LASR_KILL_SWITCH_PATH", str(kill_file))
    assert is_kill_switch_active() is False

    engaged = engage_kill_switch("operator emergency stop")
    assert engaged["active"] is True
    assert "operator emergency stop" in engaged["reason"]
    with pytest.raises(KillSwitchActive):
        assert_not_killed("unit-test")

    # ToolExecutor shell and http_request fail fast with kill_switch_active.
    store = EventStore(tmp_path / "tools.db")
    tools = ToolExecutor(
        store=store, run_id="ks-run", workspace=tmp_path / "ws",
        scope=HuntScope.build("http://127.0.0.1:9"),
    )
    try:
        sh_res = tools.execute("shell", {"command": "echo should-not-run"})
        assert sh_res["error"] == "kill_switch_active"
        http_res = tools.execute("http_request", {"method": "GET", "url": "http://127.0.0.1:9/"})
        assert http_res["error"] == "kill_switch_active"
    finally:
        store.close()

    # MCP server returns structured kill_switch_active error on active worker call.
    hstore = EventStore(tmp_path / "harness.db")
    adapter = HarnessAdapter(hstore)
    server = HarnessMCPServer(adapter, coordinator_token="tok", local_coordinator=True)
    try:
        adapter.create_run(run_id="r-ks", target="http://127.0.0.1:9", scope=["http://127.0.0.1:9"])
        adapter.add_intent({
            "schema_version": "0.1.0", "run_id": "r-ks",
            "intent_id": "i-ks", "idempotency_key": "task-ks-1",
            "target": "http://127.0.0.1:9", "scope": ["http://127.0.0.1:9"],
            "objective": "kill switch test", "constraints": [],
            "budget": {"tool_calls": 5, "minutes": 5},
            "evidence_required": ["response"], "lease_seconds": 60,
        })
        tok = adapter.claim(
            run_id="r-ks", intent_id="i-ks", worker_id="w1", idempotency_key="claim-ks-1",
        )["claim_token"]
        reply = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "observe_http", "arguments": {
                "run_id": "r-ks", "intent_id": "i-ks",
                "worker_id": "w1", "claim_token": tok,
                "url": "http://127.0.0.1:9/",
            }},
        })
        assert reply is not None
        assert reply["result"]["structuredContent"]["error"] == "kill_switch_active"

        # Graceful release_claim still works while killed so leases do not hang.
        rel = adapter.release_claim("r-ks", "i-ks", "w1", tok, reason="killed")
        assert rel["released"] is True
    finally:
        adapter.close()
        hstore.close()

    # CLI clear removes kill file.
    parser = build_parser()
    cmd_kill_switch(parser.parse_args(["kill-switch", "clear", "--json"]))
    out = json.loads(capsys.readouterr().out)
    assert out["active"] is False and out["cleared"] is True
    assert clear_kill_switch()["active"] is False


def test_cross_hunt_lessons_record_redact_recall_and_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    lessons_file = tmp_path / "lessons.jsonl"
    monkeypatch.setenv("LASR_LESSONS_PATH", str(lessons_file))
    monkeypatch.setenv("LAB_TEST_TOKEN", "super-secret-lesson-token-999")

    lstore = LessonStore(lessons_file)
    rec = lstore.record(
        title="SFCC checkout price recompute check",
        lesson="Use sync_session after Camoufox login; never log super-secret-lesson-token-999",
        tags=["sfcc", "idor"],
        stack=["salesforce-commerce-cloud"],
        bug_class="CWE-639",
        outcome="confirmed",
        target_hint="shop.example.test",
    )
    assert rec["lesson_id"].startswith("lsn_")
    assert "super-secret-lesson-token-999" not in lessons_file.read_text(encoding="utf-8")

    # Duplicate record increments hits rather than duplicating entries.
    rec2 = lstore.record(
        title="SFCC checkout price recompute check",
        lesson="Use sync_session after Camoufox login; never log super-secret-lesson-token-999",
        tags=["checkout"],
        bug_class="CWE-639",
    )
    assert rec2["lesson_id"] == rec["lesson_id"]
    assert rec2["hits"] == 2
    assert "checkout" in rec2["tags"]

    # Recall surfaces relevant lesson on new run creation & via MCP tool.
    hstore = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(hstore)
    server = HarnessMCPServer(adapter, coordinator_token="tok", local_coordinator=True)
    try:
        created = adapter.create_run(
            run_id="r-new-sfcc",
            target="https://shop.example.test SFCC checkout",
            scope=["https://shop.example.test"],
        )
        assert created.get("recalled_lessons")
        assert created["recalled_lessons"][0]["lesson_id"] == rec["lesson_id"]

        mcp_rec = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "lessons", "arguments": {
                "action": "recall", "query": "sfcc checkout", "limit": 3,
            }},
        })
        assert mcp_rec is not None
        sc = mcp_rec["result"]["structuredContent"]
        assert sc["ok"] is True and sc["count"] >= 1
    finally:
        adapter.close()
        hstore.close()

    parser = build_parser()
    cmd_lessons(parser.parse_args(["lessons", "recall", "sfcc", "--json"]))
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["count"] >= 1


def test_verify_write_restore_proves_idor_and_restores_original_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    state = {"bio": "Alice original bio"}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("Authorization") != "Bearer alice":
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            raw = json.dumps({"profile": {"bio": state["bio"]}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_PATCH(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(length).decode()) if length else {}
            bio = (data.get("profile") or {}).get("bio")
            if isinstance(bio, str):
                state["bio"] = bio
            raw = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        # Direct verifier check
        rep = verify_write_restore(
            read_url=f"{base}/profile",
            write_url=f"{base}/profile",
            field_path="profile.bio",
            owner_headers={"Authorization": "Bearer alice"},
            attacker_headers={"Authorization": "Bearer bob"},
            write_method="PATCH",
            run_scope=[base],
            network_guard=NetworkGuard(allow_private=True),
        )
        assert rep["confirmed"] is True
        assert rep["restored"] is True
        assert state["bio"] == "Alice original bio"

        # MCP end-to-end check with session hydration
        hstore = EventStore(tmp_path / "wr.db")
        adapter = HarnessAdapter(hstore)
        mcp = HarnessMCPServer(adapter, coordinator_token="tok", local_coordinator=True)
        try:
            adapter.create_run(run_id="r-wr", target=base, scope=[base])
            adapter.add_intent({
                "schema_version": "0.1.0", "run_id": "r-wr",
                "intent_id": "i-wr", "idempotency_key": "task-wr-1",
                "target": base, "scope": [base],
                "objective": "write restore check", "constraints": [],
                "budget": {"tool_calls": 10, "minutes": 5},
                "evidence_required": ["response"], "lease_seconds": 60,
            })
            adapter.import_session(run_id="r-wr", session_id="alice", headers={"Authorization": "Bearer alice"})
            adapter.import_session(run_id="r-wr", session_id="bob", headers={"Authorization": "Bearer bob"})
            mcp.handle({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "claim", "arguments": {
                    "run_id": "r-wr", "intent_id": "i-wr",
                    "worker_id": "w1", "idempotency_key": "claim-wr-1",
                }},
            })
            mcp_wr = mcp.handle({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "verify_write_restore", "arguments": {
                    "run_id": "r-wr", "intent_id": "i-wr", "worker_id": "w1",
                    "read_url": f"{base}/profile", "write_url": f"{base}/profile",
                    "field_path": "profile.bio",
                    "owner_session_id": "alice", "attacker_session_id": "bob",
                }},
            })
            assert mcp_wr is not None
            sc = mcp_wr["result"]["structuredContent"]
            assert sc["ok"] is True
            assert sc["confirmed"] is True
            assert sc["restored"] is True
            assert sc["evidence_ref"].startswith("sha256:")
            assert state["bio"] == "Alice original bio"
        finally:
            adapter.close()
            hstore.close()
    finally:
        server.shutdown()
        server.server_close()


def test_unseen_access_control_benchmark_achieves_full_recall_zero_fp() -> None:
    report = run_access_control_benchmark()
    assert report["apps"] == 4
    assert report["total_scenarios"] == 12
    assert report["vulnerable_expected"] == 8
    assert report["safe_expected"] == 4
    assert report["true_positives"] == 8
    assert report["false_positives"] == 0
    assert report["recall"] == 1.0
    assert report["precision"] == 1.0
    assert report["all_writes_restored"] is True
    assert report["all_passed"] is True


def test_create_run_auto_claim_worker_caches_claim_token_in_mcp(
    tmp_path: Path,
) -> None:
    store = EventStore(tmp_path / "autoboost.db")
    adapter = HarnessAdapter(store)
    mcp = HarnessMCPServer(adapter, coordinator_token="tok", local_coordinator=True)
    try:
        created = mcp.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "create_run", "arguments": {
                "run_id": "r-auto",
                "target": "https://app.example.test",
                "scope": ["https://app.example.test"],
                "auto_claim_worker": "hunter-1",
            }},
        })
        assert created is not None
        sc = created["result"]["structuredContent"]
        assert sc["ok"] is True
        ac = sc["auto_claimed"]
        assert ac["intent_id"] == "explore-1"
        assert ac["worker_id"] == "hunter-1"
        assert ac["attempt"] == 1
        assert ac["claim_token"]

        # Subsequent worker heartbeat succeeds without passing claim_token explicitly.
        hb = mcp.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "heartbeat", "arguments": {
                "run_id": "r-auto",
                "intent_id": "explore-1",
                "worker_id": "hunter-1",
                "idempotency_key": "hb-auto-1",
                "usage_delta": {"tool_calls": 1, "minutes": 0.2},
            }},
        })
        assert hb is not None
        assert hb["result"]["structuredContent"]["ok"] is True

        # Shallow held close surfaces depth warnings and interactive auth handoff hint.
        closed = mcp.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "complete_intent", "arguments": {
                "worker_id": "hunter-1",
                "packet": {
                    "schema_version": "0.1.0",
                    "run_id": "r-auto",
                    "intent_id": "explore-1",
                    "idempotency_key": "res-auto-1",
                    "status": "held",
                    "summary": "Login page requires SSO",
                    "evidence_refs": [],
                    "negative_control_ref": None,
                    "coverage_delta": [],
                    "blockers": ["SSO login and interactive gate require operator session"],
                    "leads": [],
                    "next_intent": None,
                    "usage_delta": {"tool_calls": 1, "minutes": 0.5},
                },
            }},
        })
        assert closed is not None
        csc = closed["result"]["structuredContent"]
        assert csc["ok"] is True
        assert csc["shallow_close_warning"] is True
        assert "analyze_js" in csc["unused_lanes"]
        assert "lasr sessions capture" in csc["recommended_next_action"]
        assert "loop_warning" not in csc

        # Reopen + second zero-evidence close triggers loop_warning on close and next reopen.
        reopened1 = mcp.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "reopen", "arguments": {
                "run_id": "r-auto",
                "intent_id": "explore-1",
                "reason": "retry once",
                "idempotency_key": "reopen-auto-1",
            }},
        })
        assert reopened1 is not None
        assert "loop_warning" not in reopened1["result"]["structuredContent"]

        claimed2 = mcp.handle({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "claim", "arguments": {
                "run_id": "r-auto",
                "intent_id": "explore-1",
                "worker_id": "hunter-1",
                "idempotency_key": "claim-auto-2",
            }},
        })
        assert claimed2 is not None
        assert claimed2["result"]["structuredContent"]["ok"] is True

        closed2 = mcp.handle({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "submit_result", "arguments": {
                "worker_id": "hunter-1",
                "packet": {
                    "schema_version": "0.1.0",
                    "run_id": "r-auto",
                    "intent_id": "explore-1",
                    "idempotency_key": "res-auto-2",
                    "status": "held",
                    "summary": "Still blocked without new observations",
                    "evidence_refs": [],
                    "negative_control_ref": None,
                    "coverage_delta": [],
                    "blockers": ["still no credentials"],
                    "leads": [],
                    "next_intent": None,
                    "usage_delta": {"tool_calls": 1, "minutes": 0.5},
                },
            }},
        })
        assert closed2 is not None
        csc2 = closed2["result"]["structuredContent"]
        assert csc2["ok"] is True
        assert "2 consecutive attempts" in csc2["loop_warning"]

        reopened2 = mcp.handle({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "reopen", "arguments": {
                "run_id": "r-auto",
                "intent_id": "explore-1",
                "reason": "reopen after 2 zero-evidence rounds",
                "idempotency_key": "reopen-auto-2",
            }},
        })
        assert reopened2 is not None
        assert "Last 2 attempts" in reopened2["result"]["structuredContent"]["loop_warning"]
    finally:
        adapter.close()
        store.close()
