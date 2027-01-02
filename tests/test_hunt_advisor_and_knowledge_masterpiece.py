"""End-to-end tests for closed-loop hunt_advisor (plan_next), full pack reader,
IDF/synonym/diversity PackLibrary search, 20-rule multi-source lead_correlator,
and context-aware payload selection over MCP and CLI.
"""
from __future__ import annotations

import base64
import http.server
import json
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from lasr.harness import HarnessAdapter, SCHEMA_VERSION
from lasr.harness_mcp import HarnessMCPServer
from lasr.lead_correlator import CORRELATION_RULES
from lasr.output import parse_frame
from lasr.packs import get_default_pack_library
from lasr.store import EventStore

ROOT = Path(__file__).resolve().parents[1]


class _ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _make_jwt(payload: dict[str, Any]) -> str:
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    pl = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{hdr}.{pl}.sigplaceholder"


def test_pack_library_synonym_diversity_and_full_mcp_reader(tmp_path: Path) -> None:
    lib = get_default_pack_library()
    # Synonym expansion + cross-pack diversity
    bola_hits = lib.search("BOLA authorization", limit=8)
    assert len(bola_hits) == 8
    distinct_packs = {h["pack"] for h in bola_hits}
    assert len(distinct_packs) >= 2
    # Deterministic repeatable cached search
    assert lib.search("BOLA authorization", limit=8) == bola_hits
    # Atomic unknown CVE still yields 0 hits (no synonym false-matching)
    assert lib.search("CVE-2099-4242 UnknownStackXYZ", limit=5) == []

    store = EventStore(tmp_path / "rk.db")
    try:
        server = HarnessMCPServer(HarnessAdapter(store), coordinator_token="coord-rk")

        # 1. list_packs mode exposes every bundled item + built-in skills
        lp = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "research_knowledge", "arguments": {"list_packs": True}},
        })
        assert lp is not None
        lp_sc = lp["result"]["structuredContent"]
        assert lp_sc["ok"] is True
        assert lp_sc["mode"] == "list_packs"
        assert lp_sc["pack_count"] == len(lib.packs())
        assert lp_sc["total_items"] == sum(
            int(p.get("item_count") or 0) for p in lib.packs())
        assert len(lp_sc["builtin_skills"]) >= 5

        # 2. query mode auto-embeds query-focused top_excerpts & matched_skills
        q = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "research_knowledge",
                "arguments": {"query": "OAuth PKCE redirect_uri", "read_top": 2, "limit": 6},
            },
        })
        assert q is not None
        q_sc = q["result"]["structuredContent"]
        assert q_sc["ok"] is True
        assert len(q_sc["bundled_hits"]) >= 4
        assert len(q_sc["top_excerpts"]) == 2
        assert len(q_sc["top_excerpts"][0]["content"]) > 320
        assert q_sc["matched_skills"]

        # 3. Direct item_id read + pagination over a bundled item
        target_item = q_sc["bundled_hits"][0]["id"]
        rd = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "research_knowledge",
                "arguments": {"item_id": target_item, "offset": 0, "max_chars": 600},
            },
        })
        assert rd is not None
        rd_sc = rd["result"]["structuredContent"]
        assert rd_sc["ok"] is True
        assert rd_sc["mode"] == "read_pack_item"
        assert rd_sc["item_id"] == target_item
        assert len(rd_sc["content"]) > 100

        # 4. Direct built-in Skill playbook read
        sk = server.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "research_knowledge", "arguments": {"skill": "auth"}},
        })
        assert sk is not None
        sk_sc = sk["result"]["structuredContent"]
        assert sk_sc["ok"] is True
        assert sk_sc["mode"] == "read_skill"
        assert sk_sc["name"] == "auth"
        assert "Method:" in sk_sc["rendered"]
    finally:
        store.close()


def test_closed_loop_plan_next_scorecard_ready_args_and_batch_seeding(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")

    class _AppHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a: Any) -> None:
            pass

        def do_GET(self) -> None:
            if self.path.startswith("/api/v1/orders/"):
                body = b'{"order_id":42,"owner":"alice"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Cache", "HIT")
                self.send_header("Server", "nginx/1.18.0")
            elif self.path.startswith("/oauth/authorize"):
                body = b"oauth login"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
            elif self.path.startswith("/graphql"):
                body = b'{"data":{"__typename":"Query"}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            else:
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            if ln:
                self.rfile.read(ln)
            body = b'{"status":"created"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = _ThreadedServer(("127.0.0.1", 0), _AppHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    db_path = tmp_path / "plan.db"
    store = EventStore(db_path)
    adapter = HarnessAdapter(store)
    try:
        base = f"http://127.0.0.1:{port}"
        server = HarnessMCPServer(adapter, coordinator_token="coord-plan")
        cr = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "create_run",
                "arguments": {
                    "run_id": "run-plan",
                    "target": base,
                    "scope": [base],
                    "coordinator_token": "coord-plan",
                    "auto_claim_worker": "hunter-1",
                },
            },
        })
        assert cr is not None and cr["result"]["structuredContent"]["ok"] is True

        # Import 2 sessions: alice healthy, bob expired JWT
        adapter.import_session(
            run_id="run-plan",
            session_id="alice",
            headers={"Authorization": f"Bearer {_make_jwt({'sub': 'alice', 'exp': int(time.time() + 3600)})}"},
        )
        adapter.import_session(
            run_id="run-plan",
            session_id="bob",
            headers={"Authorization": f"Bearer {_make_jwt({'sub': 'bob', 'exp': int(time.time() - 600)})}"},
        )

        # Observe realistic multi-surface endpoints (orders ID, oauth, graphql, checkout POST)
        for method, path in (
            ("GET", "/api/v1/orders/42"),
            ("GET", "/oauth/authorize?client_id=web"),
            ("GET", "/graphql"),
            ("POST", "/api/v1/checkout"),
        ):
            r = server.handle({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "observe_http",
                    "arguments": {
                        "run_id": "run-plan",
                        "intent_id": "explore-1",
                        "worker_id": "hunter-1",
                        "method": method,
                        "url": f"{base}{path}",
                        "session_id": "alice",
                        "identity_label": "alice",
                    },
                },
            })
            assert r is not None and r["result"]["structuredContent"]["ok"] is True

        # status() embeds compact tactical_summary immediately
        st = adapter.status("run-plan")
        ts = st["tactical_summary"]
        assert "graphql" in ts["detected_stack"]
        assert "oauth_oidc" in ts["detected_stack"]
        assert ts["utilization_pct"] < 50.0
        assert "expired_sessions" in ts and "bob" in ts["expired_sessions"]
        assert "replay_matrix" in ts["missed_high_value_tools"] or "auth_audit" in ts["missed_high_value_tools"]

        # MCP plan_next returns nonce-framed full plan with ready_arguments + matched_playbooks
        pn = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "plan_next", "arguments": {"run_id": "run-plan", "max_actions": 10, "max_packs": 6}},
        })
        assert pn is not None
        assert pn["result"]["isError"] is False
        assert parse_frame(pn["result"]["content"][0]["text"]) is not None
        plan = pn["result"]["structuredContent"]
        assert plan["ok"] is True
        assert {"graphql", "oauth_oidc", "nginx"}.issubset(set(plan["detected_stack"]))
        sc = plan["utilization_scorecard"]
        assert "cross_actor_read_replay" in sc["missed_lanes"]
        assert "auth_hygiene" in sc["missed_lanes"]
        assert "graphql_hygiene" in sc["missed_lanes"]
        assert "cache_isolation" in sc["missed_lanes"]
        assert "csrf_compliance" in sc["missed_lanes"]
        assert "workflow_invariants" in sc["missed_lanes"]
        assert sc["expired_session_warning"] is True

        # Next actions have critical expired-session refresh first + pre-filled ready_arguments
        actions = plan["next_actions"]
        assert actions[0]["priority"] == "critical"
        assert actions[0]["lane"] == "session_health"
        action_by_lane = {a["lane"]: a for a in actions}
        assert "cross_actor_read_replay" in action_by_lane
        replay_args = action_by_lane["cross_actor_read_replay"]["ready_arguments"]
        assert replay_args["run_id"] == "run-plan"
        assert any("/api/v1/orders/42" in req["url"] for req in replay_args["requests"])
        assert "alice" in replay_args["actors"]
        assert action_by_lane["auth_hygiene"]["ready_arguments"]["follow_redirects"] is True
        assert action_by_lane["graphql_hygiene"]["ready_arguments"]["url"].endswith("/graphql")

        # Matched playbooks pull across multiple packs with read_call & excerpts
        packs = plan["matched_playbooks"]
        assert len(packs) >= 4
        assert len({p["pack"] for p in packs}) >= 2
        assert packs[0]["read_call"]["tool"] == "research_knowledge"
        assert packs[0].get("excerpt")

        # add_intents_batch(from_plan_next=True) seeds enriched intents with tool + pack refs
        seeded = server.handle({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "add_intents_batch",
                "arguments": {
                    "coordinator_token": "coord-plan",
                    "run_id": "run-plan",
                    "from_plan_next": True,
                    "max_intents": 4,
                },
            },
        })
        assert seeded is not None
        sd = seeded["result"]["structuredContent"]
        assert sd["ok"] is True
        assert sd["from_plan_next"] is True
        assert sd["created_count"] == 4
        assert any(
            any("suggested_tools:" in c for c in item["packet"]["constraints"])
            for item in sd["intents"]
        )

        # CLI `lasr harness plan` emits valid JSON
        proc = subprocess.run(
            [sys.executable, "-m", "lasr.cli", "harness", "plan",
             "--db", str(db_path), "--run-id", "run-plan", "--no-excerpts"],
            capture_output=True, text=True, timeout=60,
            env={"PATH": "", "PYTHONPATH": str(ROOT / "src")},
        )
        assert proc.returncode == 0, proc.stderr
        cli_out = json.loads(proc.stdout)
        assert cli_out["ok"] is True
        assert cli_out["run_id"] == "run-plan"
        assert cli_out["utilization_scorecard"]["missed_lanes"]
    finally:
        adapter.close()
        store.close()
        srv.shutdown()
        srv.server_close()


def test_20_correlation_rules_multi_source_ble_firmware_and_select_payloads(
    tmp_path: Path,
) -> None:
    assert len(CORRELATION_RULES) >= 20

    fw_file = tmp_path / "fw.elf"
    fw_file.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"OTA_KEY_12345\x00" * 4)

    store = EventStore(tmp_path / "iot-corr.db")
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(
            run_id="r-ble-corr",
            target="ble:AA:BB:CC:DD:EE:FF",
            scope=["ble:AA:BB:CC:DD:EE:FF"],
        )
        adapter.add_intent({
            "schema_version": SCHEMA_VERSION,
            "run_id": "r-ble-corr",
            "intent_id": "i-re",
            "idempotency_key": "re-corr-key-01",
            "target": "ble:AA:BB:CC:DD:EE:FF",
            "scope": ["ble:AA:BB:CC:DD:EE:FF"],
            "objective": "Correlate BLE and firmware",
            "budget": {"tool_calls": 20, "minutes": 60, "tokens": None},
            "intent_mode": "artifact",
        })
        tok = adapter.claim(
            run_id="r-ble-corr", intent_id="i-re",
            worker_id="w-iot", idempotency_key="claim-iot-01",
        )["claim_token"]

        adapter.ingest_artifacts(
            run_id="r-ble-corr", path=str(fw_file),
            intent_id="i-re", worker_id="w-iot", claim_token=tok,
        )
        adapter.observe_ble(
            run_id="r-ble-corr", intent_id="i-re", worker_id="w-iot", claim_token=tok,
            action="write", device_address="AA:BB:CC:DD:EE:FF",
            service_uuid="fff0", char_uuid="fff1", data_hex="0102",
            ble_backend=lambda **_kw: {"written_bytes": 2, "frame": {"raw_hex": "0102", "byte_length": 2}},
        )

        # Multi-source correlate_leads automatically triggers ble_writable_char_plus_firmware!
        corr = adapter.correlate_leads(run_id="r-ble-corr")
        rule_ids = {c["rule_id"] for c in corr["correlations"]}
        assert "ble_writable_char_plus_firmware" in rule_ids

        # Context-aware exploit_payloads over MCP routes through select_payloads
        server = HarnessMCPServer(adapter, coordinator_token="coord-p")
        sel = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "exploit_payloads",
                "arguments": {
                    "bug_class": "sqli",
                    "context": "numeric parameter",
                },
            },
        })
        assert sel is not None
        sel_sc = sel["result"]["structuredContent"]
        assert sel_sc["ok"] is True
        assert sel_sc["selection"]["context"] == "numeric parameter"
        assert sel_sc["count"] >= 2
    finally:
        adapter.close()
        store.close()
