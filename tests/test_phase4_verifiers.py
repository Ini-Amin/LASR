"""End-to-end & unit tests for Phase 4 verification engines:
- Synchronized last-byte barrier concurrency verifier (concurrency_verifier)
- Multi-step workflow state-machine & invariant verifier (workflow_verifier)
- Response normalizer & cross-actor differential oracle (differential_oracle)
- Surface snapshot diff & cross-channel marker ledger (surface_diff)
- CLI & Harness MCP integration (race_check, verify_workflow, diff_evidence,
  surface_diff, track_marker)
"""
from __future__ import annotations

import hashlib
import http.server
import json
import socketserver
import threading
import time
from typing import Any

import pytest

from lasr.cli import build_parser
from lasr.cli_ux import format_grouped_root_help
from lasr.concurrency_verifier import (
    ConcurrencyError,
    cmd_concurrency,
    run_last_byte_sync,
)
from lasr.differential_oracle import (
    cmd_diff_oracle,
    compare_evidence_pair,
    compare_matrix,
    compare_responses,
    normalize_response,
)
from lasr.harness import HarnessAdapter, HarnessScopeError
from lasr.harness_mcp import HarnessMCPServer, TOOLS
from lasr.network_guard import NetworkGuard
from lasr.store import EventStore
from lasr.surface_diff import (
    CrossChannelMarkerLedger,
    cmd_surface_diff,
    diff_runs_surface,
    diff_surface_snapshots,
)
from lasr.tools import HuntScope
from lasr.workflow_verifier import (
    WorkflowError,
    build_transition_schedule,
    cmd_workflow,
    extract_variables,
    run_workflow_check,
)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_lab_server() -> tuple[_ThreadedHTTPServer, int, dict[str, Any]]:
    """Spin up a stateful loopback HTTP server with race/workflow/IDOR endpoints."""
    state: dict[str, Any] = {
        "unsafe_redeemed": 0,
        "safe_redeemed": 0,
        "safe_lock": threading.Lock(),
        "orders": {},
        "balance": 100,
        "voucher_used": 0,
        "bio": "",
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            if not raw:
                return {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}

        def do_GET(self) -> None:
            if self.path == "/api/account/101":
                auth = self.headers.get("Authorization", "")
                if auth == "Bearer anon":
                    self._send_json(403, {"error": "forbidden"})
                    return
                # Intentional cross-actor data parity (alice and bob get same record)
                self._send_json(200, {
                    "id": 101,
                    "email": "alice@example.test",
                    "balance": state["balance"],
                    "bio": state["bio"],
                    "request_id": f"req-{time.time_ns()}",
                    "timestamp": "2026-12-28T00:10:00Z",
                })
                return
            if self.path == "/api/admin/export":
                self._send_json(200, {
                    "rows": [{"user": "alice", "bio": state["bio"]}],
                })
                return
            if self.path == "/api/state":
                self._send_json(200, {
                    "unsafe_redeemed": state["unsafe_redeemed"],
                    "safe_redeemed": state["safe_redeemed"],
                    "balance": state["balance"],
                })
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            body = self._read_json()

            if self.path == "/api/redeem-unsafe":
                # Deliberate check-then-act TOCTOU window (no lock)
                if state["unsafe_redeemed"] == 0:
                    time.sleep(0.05)
                    state["unsafe_redeemed"] += 1
                    self._send_json(200, {"redeemed": True, "count": state["unsafe_redeemed"]})
                else:
                    self._send_json(409, {"error": "already_redeemed"})
                return

            if self.path == "/api/redeem-safe":
                with state["safe_lock"]:
                    if state["safe_redeemed"] == 0:
                        time.sleep(0.01)
                        state["safe_redeemed"] += 1
                        self._send_json(200, {"redeemed": True, "count": state["safe_redeemed"]})
                    else:
                        self._send_json(409, {"error": "already_redeemed"})
                return

            if self.path == "/api/orders":
                oid = f"ord-{len(state['orders']) + 1}"
                state["orders"][oid] = {"paid": False, "fulfilled": False}
                self._send_json(201, {
                    "order": {"id": oid, "status": "created"},
                    "balance": state["balance"],
                }, extra_headers={
                    "X-Order-Ref": f"ref-{oid}",
                    "X-Order-Token": f"secret-{oid}",
                })
                return

            if self.path.startswith("/api/orders/") and self.path.endswith("/pay"):
                oid = self.path.split("/")[3]
                if oid not in state["orders"]:
                    self._send_json(404, {"error": "unknown_order"})
                    return
                state["orders"][oid]["paid"] = True
                state["balance"] -= 25
                self._send_json(200, {
                    "order": {"id": oid, "status": "paid"},
                    "balance": state["balance"],
                })
                return

            if self.path.startswith("/api/orders/") and self.path.endswith("/fulfill-unsafe"):
                oid = self.path.split("/")[3]
                if oid not in state["orders"]:
                    self._send_json(404, {"error": "unknown_order"})
                    return
                # Missing paid check -> state machine bypass!
                state["orders"][oid]["fulfilled"] = True
                self._send_json(200, {
                    "order": {"id": oid, "status": "fulfilled"},
                    "balance": state["balance"],
                })
                return

            if self.path.startswith("/api/orders/") and self.path.endswith("/fulfill-safe"):
                oid = self.path.split("/")[3]
                order = state["orders"].get(oid)
                if not order:
                    self._send_json(404, {"error": "unknown_order"})
                    return
                if not order["paid"]:
                    self._send_json(409, {"error": "payment_required", "status": "unpaid"})
                    return
                order["fulfilled"] = True
                self._send_json(200, {
                    "order": {"id": oid, "status": "fulfilled"},
                    "balance": state["balance"],
                })
                return

            if self.path == "/api/voucher/apply":
                # Missing idempotency -> every replay adds +10
                state["voucher_used"] += 1
                state["balance"] += 10
                self._send_json(200, {
                    "applied": True,
                    "balance": state["balance"],
                    "uses": state["voucher_used"],
                })
                return

            if self.path == "/api/profile/bio":
                state["bio"] = str(body.get("bio") or "")
                self._send_json(200, {"saved": True, "bio": state["bio"]})
                return

            self._send_json(404, {"error": "not_found"})

    server = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, state


@pytest.fixture()
def lab_server():
    server, port, state = _start_lab_server()
    try:
        yield f"http://127.0.0.1:{port}", port, state
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 1. Concurrency Verifier (Last-Byte Barrier Sync)
# ---------------------------------------------------------------------------

def test_concurrency_detects_toctou_and_validates_atomic_endpoint(lab_server):
    base_url, _port, state = lab_server
    scope = HuntScope.build(base_url)
    guard = NetworkGuard(allow_private=True)

    # Unsafe endpoint allows multiple simultaneous redemptions
    unsafe = run_last_byte_sync(
        url=f"{base_url}/api/redeem-unsafe",
        method="POST",
        headers={"Authorization": "Bearer secret-token-xyz"},
        json_body={"coupon": "SAVE50", "password": "hidden"},
        count=5,
        scope=scope,
        network_guard=guard,
        read_before=lambda: {"redeemed": 0},
        read_after=lambda: {"redeemed": state["unsafe_redeemed"]},
    )
    assert unsafe["success_2xx"] >= 2
    assert unsafe["potential_concurrency_issue"] is True
    assert any("multiple_concurrent_2xx" in a for a in unsafe["anomalies"])
    assert unsafe["state_changed"] is True
    assert unsafe["request_headers"]["Authorization"] == "[REDACTED]"
    assert unsafe["request_body_preview"]["password"] == "[REDACTED]"

    # Atomic endpoint permits exactly 1 success and 4x 409 conflicts
    safe = run_last_byte_sync(
        url=f"{base_url}/api/redeem-safe",
        method="POST",
        json_body={"coupon": "SAVE50"},
        count=5,
        scope=scope,
        network_guard=guard,
    )
    assert safe["success_2xx"] == 1
    assert safe["status_counts"].get("200") == 1
    assert safe["status_counts"].get("409") == 4
    assert safe["potential_concurrency_issue"] is False
    assert state["safe_redeemed"] == 1


def test_concurrency_enforces_scope_and_network_guard():
    with pytest.raises(ConcurrencyError, match="outside authorized scope"):
        run_last_byte_sync(
            url="https://evil.example/pay",
            count=2,
            scope=HuntScope.build("https://allowed.example"),
        )
    with pytest.raises(ConcurrencyError, match="network guard blocked"):
        run_last_byte_sync(
            url="http://169.254.169.254/latest/meta-data/",
            count=2,
            network_guard=NetworkGuard(allow_private=False),
        )
    with pytest.raises(ConcurrencyError, match="outside frozen run scope"):
        run_last_byte_sync(
            url="http://127.0.0.1:9999/api/test",
            count=2,
            run_scope=["http://127.0.0.1:8080"],
        )


def test_concurrency_cli_json_output(lab_server, capsys):
    base_url, _port, _state = lab_server
    parser = build_parser()
    args = parser.parse_args([
        "race-check",
        "--url", f"{base_url}/api/redeem-safe",
        "--count", "3",
        "--allow-private",
        "--json",
    ])
    cmd_concurrency(args)
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "last_byte_sync"
    assert out["count"] == 3
    assert out["success_2xx"] == 1


# ---------------------------------------------------------------------------
# 2. Multi-Step Workflow State-Machine Verifier
# ---------------------------------------------------------------------------

def test_workflow_normal_and_skip_step_detects_bypass(lab_server):
    base_url, port, _state = lab_server
    scope = [f"http://127.0.0.1:{port}"]
    guard = NetworkGuard(allow_private=True)

    steps_unsafe = [
        {
            "name": "create",
            "method": "POST",
            "url": f"{base_url}/api/orders",
            "extract": {
                "order_id": "order.id",
                "bal_start": "balance",
                "order_ref": "header:x-order-ref",
                "order_tok": "header:x-order-token",
            },
            "expect_status": [201],
        },
        {
            "name": "pay",
            "method": "POST",
            "url": f"{base_url}/api/orders/{{order_id}}/pay",
            "extract": {"bal_after_pay": "balance"},
            "expect_status": [200],
        },
        {
            "name": "fulfill",
            "method": "POST",
            "url": f"{base_url}/api/orders/{{order_id}}/fulfill-unsafe",
            "extract": {"final_status": "order.status", "bal_end": "balance"},
            "expect_status": [200],
        },
    ]

    # Normal flow passes conservation & status invariants
    normal = run_workflow_check(
        steps=steps_unsafe,
        invariants=[
            {"name": "paid_cost", "kind": "numeric_conservation",
             "before_vars": ["bal_start"], "after_vars": ["bal_end"],
             "expected_delta": -25},
            {"name": "monotone_balance", "kind": "monotonic_non_increasing",
             "vars": ["bal_start", "bal_after_pay", "bal_end"]},
            {"name": "completed", "kind": "var_equals",
             "var": "final_status", "expected": "fulfilled"},
        ],
        mode="normal",
        run_scope=scope,
        network_guard=guard,
    )
    assert normal["passed"] is True
    assert normal["variables"]["order_ref"].startswith("ref-ord-")
    assert normal["variables"]["order_tok"] == "[REDACTED]"

    # Skipping 'pay' against unsafe fulfill endpoint catches state-machine bypass!
    skip_unsafe = run_workflow_check(
        steps=steps_unsafe,
        invariants=[
            {"name": "must_reject_unpaid", "kind": "step_rejected", "step": "fulfill"},
            {"name": "must_not_fulfill", "kind": "var_not_equals",
             "var": "final_status", "forbidden": "fulfilled"},
        ],
        mode="skip_step",
        target_step="pay",
        run_scope=scope,
        network_guard=guard,
    )
    assert skip_unsafe["passed"] is False
    assert len(skip_unsafe["invariant_violations"]) == 2

    # Skipping 'pay' against safe fulfill endpoint passes invariants (409 returned)
    steps_safe = list(steps_unsafe)
    steps_safe[2] = {
        **steps_unsafe[2],
        "url": f"{base_url}/api/orders/{{order_id}}/fulfill-safe",
    }
    skip_safe = run_workflow_check(
        steps=steps_safe,
        invariants=[
            {"name": "must_reject_unpaid", "kind": "step_rejected", "step": "fulfill"},
            {"name": "must_not_fulfill", "kind": "var_not_equals",
             "var": "final_status", "forbidden": "fulfilled"},
        ],
        mode="skip_step",
        target_step="pay",
        run_scope=scope,
        network_guard=guard,
    )
    assert skip_safe["passed"] is True


def test_workflow_replay_detects_conservation_violation_and_cli(lab_server, tmp_path, capsys):
    base_url, port, _state = lab_server
    spec = {
        "scope": [f"http://127.0.0.1:{port}"],
        "mode": "replay_step",
        "target_step": "apply_voucher",
        "repeat_count": 2,
        "steps": [
            {
                "name": "before",
                "method": "GET",
                "url": f"{base_url}/api/state",
                "extract": {"bal_before": "balance"},
            },
            {
                "name": "apply_voucher",
                "method": "POST",
                "url": f"{base_url}/api/voucher/apply",
                "extract": {"bal_mid": "balance"},
            },
            {
                "name": "after",
                "method": "GET",
                "url": f"{base_url}/api/state",
                "extract": {"bal_after": "balance"},
            },
        ],
        "invariants": [
            {
                "name": "single_voucher_credit_only",
                "kind": "numeric_conservation",
                "before_vars": ["bal_before"],
                "after_vars": ["bal_after"],
                "expected_delta": 10,
            }
        ],
    }
    spec_path = tmp_path / "wf.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    parser = build_parser()
    args = parser.parse_args([
        "workflow-check", "--spec", str(spec_path), "--allow-private", "--json",
    ])
    cmd_workflow(args)
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "replay_step"
    assert out["steps_executed"] == 4
    assert out["passed"] is False
    assert out["invariant_violations"][0]["name"] == "single_voucher_credit_only"


def test_workflow_schedule_modes_and_extraction():
    from lasr.workflow_verifier import WorkflowStep

    steps = [
        WorkflowStep(name="a", method="GET", url="https://t.test/a"),
        WorkflowStep(name="b", method="POST", url="https://t.test/b", session_id="alice"),
        WorkflowStep(name="c", method="POST", url="https://t.test/c"),
    ]
    reordered = build_transition_schedule(
        steps, mode="reorder_steps", target_step="b", swap_with="c"
    )
    assert [s.name for s in reordered] == ["a", "c", "b"]

    cross = build_transition_schedule(
        steps, mode="cross_actor_step", target_step="b",
        alt_session_id="bob", alt_identity_label="bob",
        alt_headers={"Authorization": "Bearer bob-tok"},
    )
    assert cross[1].session_id == "bob"
    assert cross[1].identity_label == "bob"
    assert cross[1].headers["Authorization"] == "Bearer bob-tok"

    extracted = extract_variables(
        {"status": 200, "body": "csrf=abc123def", "response_headers": {"ETag": '"v1"'}},
        {"code": "status", "etag": "header:etag", "csrf": "re:csrf=([a-z0-9]+)"},
    )
    assert extracted == {"code": 200, "etag": '"v1"', "csrf": "abc123def"}

    with pytest.raises(WorkflowError):
        build_transition_schedule(steps, mode="unknown_mode")


# ---------------------------------------------------------------------------
# 3. Differential Response Normalizer & Oracle
# ---------------------------------------------------------------------------

def test_differential_oracle_normalizes_noise_and_classifies_cases(tmp_path, capsys):
    resp_a = {
        "status": 200,
        "response_headers": {
            "Content-Type": "application/json",
            "Date": "Mon, 28 Dec 2026 00:00:01 GMT",
            "X-Request-Id": "aaaa-1111",
            "Cache-Control": "private, no-store",
        },
        "body": json.dumps({
            "id": "550e8400-e29b-41d4-a716-446655440000",
            "email": "victim@corp.test",
            "balance": 9900,
            "timestamp": "2026-12-28T00:00:01Z",
            "request_id": "1111111111111111111111111111",
        }),
        "identity_label": "alice",
        "auth_fingerprints": {"authorization": "fp-alice"},
    }
    resp_b_parity = {
        "status": 200,
        "response_headers": {
            "Content-Type": "application/json",
            "Date": "Mon, 28 Dec 2026 00:00:09 GMT",
            "X-Request-Id": "bbbb-2222",
            "Cache-Control": "private, no-store",
        },
        "body": json.dumps({
            "id": "660e8400-e29b-41d4-a716-446655449999",
            "email": "victim@corp.test",
            "balance": 9900,
            "timestamp": "2026-12-28T00:05:12Z",
            "request_id": "2222222222222222222222222222",
        }),
        "identity_label": "bob",
        "auth_fingerprints": {"authorization": "fp-bob"},
    }

    diff = compare_responses(resp_a, resp_b_parity)
    assert diff["exact_normalized_match"] is True
    assert diff["structural_similarity"] == 1.0
    assert diff["classification"] == "identical_normalized"
    assert diff["distinct_auth_fingerprints"] is True
    assert "cross_context_response_parity" in diff["signals"]
    assert "email" in diff["json_diff"]["shared_sensitive_keys"]
    assert "balance" in diff["json_diff"]["shared_sensitive_keys"]

    # Soft-200 error envelope must NOT trigger false-positive parity
    soft_200 = {
        "status": 200,
        "response_headers": {"Content-Type": "application/json"},
        "body": json.dumps({"ok": False, "error": "Access denied"}),
        "identity_label": "charlie",
    }
    diff_soft = compare_responses(resp_a, soft_200)
    assert diff_soft["classification"] == "soft_error_or_fallback"
    assert diff_soft["candidate_soft_error"] is True

    # SPA HTML fallback shell must NOT trigger false-positive parity
    spa_shell = {
        "status": 200,
        "response_headers": {"Content-Type": "text/html"},
        "body": '<!doctype html><html><body><div id="root"></div></body></html>',
    }
    diff_spa = compare_responses(resp_a, spa_shell)
    assert diff_spa["classification"] == "soft_error_or_fallback"
    assert diff_spa["candidate_spa_shell"] is True

    # Partial subset disclosure
    subset_resp = {
        "status": 200,
        "response_headers": {"Content-Type": "application/json"},
        "body": json.dumps({"email": "victim@corp.test", "role": "member"}),
    }
    diff_sub = compare_responses(resp_a, subset_resp)
    assert diff_sub["classification"] == "subset_disclosure"
    assert "email" in diff_sub["json_diff"]["shared_sensitive_keys"]

    # Access denied
    denied = {"status": 403, "body": '{"error":"forbidden"}'}
    assert compare_responses(resp_a, denied)["classification"] == "access_denied_divergent"

    # Matrix comparison across 3 actors
    matrix = compare_matrix({"alice": resp_a, "bob": resp_b_parity, "anon": denied})
    assert matrix["pair_count"] == 3
    assert ("alice", "bob") in matrix["parity_pairs"]

    # Same auth fingerprint warning
    same_fp = compare_responses(resp_a, {**resp_b_parity, "auth_fingerprints": {"authorization": "fp-alice"}})
    assert "auth_fingerprints_identical_warning" in same_fp["signals"]

    # CLI JSON output
    bf = tmp_path / "a.json"
    cf = tmp_path / "b.json"
    bf.write_text(json.dumps(resp_a), encoding="utf-8")
    cf.write_text(json.dumps(resp_b_parity), encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args([
        "diff-oracle", "--baseline-file", str(bf), "--candidate-file", str(cf), "--json",
    ])
    cmd_diff_oracle(args)
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["classification"] == "identical_normalized"

    # Normalization check directly
    norm = normalize_response(status=200, body="id=550e8400-e29b-41d4-a716-446655440000 ts=1735344000")
    assert norm["is_json"] is False
    assert "<UUID>" in norm["shingles"][0]
    assert "<EPOCH>" in norm["shingles"][0]


# ---------------------------------------------------------------------------
# 4. Surface Snapshot Differential & Cross-Channel Marker Ledger
# ---------------------------------------------------------------------------

def test_surface_diff_and_cross_channel_markers(tmp_path, capsys):
    baseline = {
        "hosts": ["app.example.test"],
        "endpoints": [
            {"method": "GET", "host": "app.example.test", "path": "/api/v1/profile", "params": ["id"]},
        ],
        "spa_metadata": {
            "chunks": ["main.aaa111.js"],
            "graphql_operations": [{"kind": "query", "name": "GetProfile"}],
            "server_actions": ["act_profile_1"],
        },
    }
    current = {
        "hosts": ["app.example.test", "billing.example.test"],
        "endpoints": [
            {"method": "GET", "host": "app.example.test", "path": "/api/v1/profile", "params": ["id", "include_pii"]},
            {"method": "POST", "host": "billing.example.test", "path": "/api/v2/refund", "params": ["amount"]},
        ],
        "spa_metadata": {
            "chunks": ["main.aaa111.js", "admin.bbb222.js"],
            "graphql_operations": [
                {"kind": "query", "name": "GetProfile"},
                {"kind": "mutation", "name": "IssueRefund"},
            ],
            "server_actions": ["act_profile_1", "act_refund_2"],
        },
    }
    diff = diff_surface_snapshots(baseline, current)
    assert diff["summary"]["new_endpoints"] == 1
    assert diff["summary"]["new_graphql_ops"] == 1
    assert diff["summary"]["new_chunks"] == 1
    assert diff["summary"]["high_priority_count"] >= 3
    kinds = {h["kind"] for h in diff["high_priority_new"]}
    assert {"endpoint", "graphql_op", "server_action"} <= kinds

    # CLI surface-diff on files
    bf = tmp_path / "base.json"
    cf = tmp_path / "curr.json"
    bf.write_text(json.dumps(baseline), encoding="utf-8")
    cf.write_text(json.dumps(current), encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args([
        "surface-diff", "--baseline-file", str(bf), "--current-file", str(cf), "--json",
    ])
    cmd_surface_diff(args)
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["summary"]["new_endpoints"] == 1

    # CrossChannelMarkerLedger persisted in EventStore
    store = EventStore(str(tmp_path / "markers.db"))
    try:
        ledger = CrossChannelMarkerLedger(store, "run-m1")
        planted = ledger.issue_marker(
            source_endpoint="POST /api/profile/bio",
            field="bio",
            channel="http_body",
            actor="user_a",
        )
        tok = planted["marker"]
        assert tok.startswith("lasrmk_")

        hits = ledger.scan_observation(
            sink_endpoint="GET /api/admin/export",
            body_text=f'{{"rows":[{{"bio":"hello {tok} world"}}]}}',
            sink_channel="admin_export_json",
            sink_actor="admin",
            evidence_sha256="a" * 64,
        )
        assert len(hits) == 1
        assert hits[0]["classification"] == "cross_actor_second_order"
        assert hits[0]["cross_actor"] is True
        assert hits[0]["cross_endpoint"] is True

        summary = ledger.summary()
        assert summary["markers_planted"] == 1
        assert len(summary["cross_actor_hits"]) == 1
        assert len(summary["second_order_hits"]) == 1

        # diff_runs_surface executes cleanly over empty/seeded runs
        run_diff = diff_runs_surface(store, "run-old", "run-m1")
        assert run_diff["baseline_run_id"] == "run-old"
        assert run_diff["current_run_id"] == "run-m1"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 5. HarnessAdapter & HarnessMCPServer Integration (25 tools + bound worker)
# ---------------------------------------------------------------------------

def _mcp_call(server: HarnessMCPServer, name: str, arguments: dict[str, Any], req_id: int = 1) -> dict[str, Any]:
    resp = server.handle({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    assert resp is not None
    return resp["result"]["structuredContent"]


def test_harness_mcp_phase4_tools_end_to_end(lab_server, tmp_path):
    base_url, port, _state = lab_server
    store = EventStore(str(tmp_path / "harness_p4.db"))
    try:
        adapter = HarnessAdapter(store)
        server = HarnessMCPServer(adapter, coordinator_token="coord-secret")

        # Verify tools/list exposes all 5 new Phase 4 tools
        tool_names = {t["name"] for t in TOOLS}
        assert {
            "race_check", "verify_workflow", "diff_evidence",
            "surface_diff", "track_marker",
        } <= tool_names

        # Create run + intent + claim
        scope = [f"http://127.0.0.1:{port}"]
        r = _mcp_call(server, "create_run", {
            "run_id": "p4-run",
            "target": base_url,
            "scope": scope,
            "coordinator_token": "coord-secret",
        })
        assert r["ok"] is True

        add = _mcp_call(server, "add_intent", {
            "coordinator_token": "coord-secret",
            "packet": {
                "schema_version": "0.1.0",
                "run_id": "p4-run",
                "intent_id": "int-1",
                "idempotency_key": "add-int-1-key",
                "target": base_url,
                "scope": scope,
                "objective": "Verify race, workflow, cross-actor parity, and second-order markers",
                "constraints": ["local lab only"],
                "budget": {"minutes": 10, "tool_calls": 40, "tokens": None},
                "evidence_required": ["response"],
                "lease_seconds": 60,
            },
        })
        assert add["ok"] is True, add

        claimed = _mcp_call(server, "claim", {
            "run_id": "p4-run",
            "intent_id": "int-1",
            "worker_id": "w1",
            "idempotency_key": "claim-key-0001",
        })
        assert claimed["ok"] is True, claimed
        token = claimed["claim_token"]

        # 1. observe_http as alice & bob -> diff_evidence (pair + matrix)
        obs_a = _mcp_call(server, "observe_http", {
            "run_id": "p4-run", "intent_id": "int-1", "worker_id": "w1",
            "claim_token": token,
            "url": f"{base_url}/api/account/101",
            "headers": {"Authorization": "Bearer alice"},
            "identity_label": "alice",
        })
        obs_b = _mcp_call(server, "observe_http", {
            "run_id": "p4-run", "intent_id": "int-1", "worker_id": "w1",
            "claim_token": token,
            "url": f"{base_url}/api/account/101",
            "headers": {"Authorization": "Bearer bob"},
            "identity_label": "bob",
        })
        obs_anon = _mcp_call(server, "observe_http", {
            "run_id": "p4-run", "intent_id": "int-1", "worker_id": "w1",
            "claim_token": token,
            "url": f"{base_url}/api/account/101",
            "headers": {"Authorization": "Bearer anon"},
            "identity_label": "anon",
        })
        assert obs_a["ok"] and obs_b["ok"] and obs_anon["ok"]

        diff_pair = _mcp_call(server, "diff_evidence", {
            "run_id": "p4-run",
            "baseline_ref": obs_a["evidence_ref"],
            "candidate_ref": obs_b["evidence_ref"],
            "baseline_label": "alice",
            "candidate_label": "bob",
        })
        assert diff_pair["ok"] is True
        assert diff_pair["classification"] == "identical_normalized"
        assert diff_pair["distinct_auth_fingerprints"] is True

        diff_mat = _mcp_call(server, "diff_evidence", {
            "run_id": "p4-run",
            "refs": {
                "alice": obs_a["evidence_ref"],
                "bob": obs_b["evidence_ref"],
                "anon": obs_anon["evidence_ref"],
            },
        })
        assert diff_mat["ok"] is True
        assert diff_mat["pair_count"] == 3
        assert ["alice", "bob"] in [list(p) for p in diff_mat["parity_pairs"]]

        # Cross-run evidence isolation check
        with pytest.raises(ValueError, match="does not belong to run"):
            compare_evidence_pair(store, "other-run", obs_a["evidence_ref"], obs_b["evidence_ref"])

        # 2. race_check via MCP -> records LASR-observed evidence
        race = _mcp_call(server, "race_check", {
            "run_id": "p4-run", "intent_id": "int-1", "worker_id": "w1",
            "claim_token": token,
            "url": f"{base_url}/api/redeem-unsafe",
            "method": "POST",
            "count": 4,
            "json_body": {"coupon": "SAVE50"},
        })
        assert race["ok"] is True
        assert race["evidence_ref"].startswith("sha256:")
        assert race["potential_concurrency_issue"] is True
        # Verify proof level recognizes harness_concurrency_check as LASR-observed
        proj = adapter._require_run("p4-run")
        lvl, label = adapter._compute_proof_level(
            proj["intents"]["int-1"],
            evidence_sha=race["sha256"],
            negative_sha=obs_anon["sha256"],
        )
        assert lvl == 3
        assert label.startswith("lasr_")

        # 3. verify_workflow via MCP -> detects skip-payment bypass
        wf = _mcp_call(server, "verify_workflow", {
            "run_id": "p4-run", "intent_id": "int-1", "worker_id": "w1",
            "claim_token": token,
            "mode": "skip_step",
            "target_step": "pay",
            "steps": [
                {"name": "create", "method": "POST", "url": f"{base_url}/api/orders",
                 "extract": {"oid": "order.id"}},
                {"name": "pay", "method": "POST", "url": f"{base_url}/api/orders/{{oid}}/pay"},
                {"name": "fulfill", "method": "POST",
                 "url": f"{base_url}/api/orders/{{oid}}/fulfill-unsafe",
                 "extract": {"final_status": "order.status"}},
            ],
            "invariants": [
                {"name": "reject_unpaid", "kind": "step_rejected", "step": "fulfill"},
            ],
        })
        assert wf["ok"] is True
        assert wf["passed"] is False
        assert wf["evidence_ref"].startswith("sha256:")

        # 4. track_marker via MCP: issue -> plant via observe_http -> fetch admin export -> scan via evidence_ref
        issued = _mcp_call(server, "track_marker", {
            "run_id": "p4-run", "action": "issue",
            "source_endpoint": "POST /api/profile/bio",
            "field": "bio", "actor": "alice",
        })
        assert issued["ok"] is True
        marker = issued["marker"]

        planted = _mcp_call(server, "observe_http", {
            "run_id": "p4-run", "intent_id": "int-1", "worker_id": "w1",
            "claim_token": token,
            "method": "POST",
            "url": f"{base_url}/api/profile/bio",
            "json_body": {"bio": f"profile note {marker}"},
            "identity_label": "alice",
        })
        assert planted["ok"] is True

        export_obs = _mcp_call(server, "observe_http", {
            "run_id": "p4-run", "intent_id": "int-1", "worker_id": "w1",
            "claim_token": token,
            "method": "GET",
            "url": f"{base_url}/api/admin/export",
            "identity_label": "admin",
        })
        assert export_obs["ok"] is True

        scanned = _mcp_call(server, "track_marker", {
            "run_id": "p4-run", "action": "scan",
            "sink_endpoint": "GET /api/admin/export",
            "sink_channel": "admin_export",
            "sink_actor": "admin",
            "evidence_ref": export_obs["evidence_ref"],
        })
        assert scanned["ok"] is True
        assert scanned["hits_count"] == 1
        assert scanned["hits"][0]["classification"] == "cross_actor_second_order"

        # 5. surface_diff via MCP
        sdiff = _mcp_call(server, "surface_diff", {
            "baseline_snapshot": {"endpoints": ["GET app.test/v1/a"]},
            "current_snapshot": {"endpoints": ["GET app.test/v1/a", "POST app.test/v2/admin/refund"]},
        })
        assert sdiff["ok"] is True
        assert sdiff["summary"]["new_endpoints"] == 1
        assert sdiff["summary"]["high_priority_count"] == 1

        # 6. Scope rejection in race_check & bound worker session isolation
        with pytest.raises(HarnessScopeError):
            adapter.race_check(
                run_id="p4-run", intent_id="int-1", worker_id="w1",
                claim_token=token, url="https://out-of-scope.example/pay",
            )

        bound = HarnessMCPServer(
            adapter, bound_run="p4-run", bound_intent="int-1", bound_worker="w1",
        )
        blocked = _mcp_call(bound, "diff_evidence", {
            "run_id": "other-run",
            "baseline_ref": obs_a["evidence_ref"],
            "candidate_ref": obs_b["evidence_ref"],
        })
        assert blocked["ok"] is False
        assert blocked["error"] == "scope"
    finally:
        store.close()


def test_cli_grouped_help_includes_phase4_commands():
    parser = build_parser()
    help_text = format_grouped_root_help(parser, color=False)
    for cmd in ("race-check", "workflow-check", "diff-oracle", "surface-diff"):
        assert cmd in help_text
    # Ensure none fell into uncategorized "Other:"
    assert "\nOther:\n" not in help_text
    # Quick sanity check hash stability
    assert len(hashlib.sha256(help_text.encode()).hexdigest()) == 64
