"""Comprehensive tests for Access-Mode & Resource Ownership Graph runtime."""
from __future__ import annotations

import argparse
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from lasr.access_graph import (
    AccessGraphSnapshot,
    IdentityAccessState,
    OwnedResource,
    add_access_graph_parser,
    build_access_graph,
    check_authz_intent_precondition,
    cmd_access_graph,
    format_access_graph_summary,
    project_access_graph,
)
from lasr.engine import HuntConfig
from lasr.identities import Identity, IdentityJar
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine


def _write_identities_file(path: Path) -> Path:
    payload = {
        "identities": {
            "alice": {
                "headers": {
                    "Authorization": "Bearer alice-secret-bearer-token-1234",
                    "X-API-Key": "alice-secret-apikey-5678",
                },
                "cookies": {
                    "sid": "alice-secret-session-cookie-9999",
                },
            },
            "bob": {
                "headers": {
                    "Authorization": "Bearer bob-secret-bearer-token-4321",
                },
                "cookies": {
                    "sid": "bob-secret-session-cookie-8888",
                    "csrf_cookie": "bob-secret-csrf-cookie-7777",
                },
            },
        },
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _record_http(
    store: EventStore,
    run_id: str,
    *,
    identity: str,
    method: str,
    url: str,
    status: int,
    final_url: str | None = None,
    headers: dict[str, str] | None = None,
    body: str = "",
    evidence_sha256: str = "",
    intent_id: str = "i1",
) -> None:
    store.append("hunt.tool_call", {
        "run_id": run_id,
        "role": "worker",
        "intent_id": intent_id,
        "tool": "http_request",
        "arguments": {"method": method, "url": url, "identity": identity},
    })
    store.append("hunt.tool_result", {
        "run_id": run_id,
        "role": "worker",
        "intent_id": intent_id,
        "tool": "http_request",
        "status": "completed",
        "result": {
            "status": status,
            "url": final_url or url,
            "identity": identity,
            "headers": headers or {},
            "body": body,
            "evidence_sha256": evidence_sha256,
        },
    })


def test_unauth_partial_rich_transitions_and_anonymous_isolation(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    ident_path = _write_identities_file(tmp_path / "identities.json")
    jar = IdentityJar.load(ident_path)
    try:
        run_id = "run-transitions"
        store.append("hunt.started", {
            "run_id": run_id,
            "goal": "test authz",
            "target": "https://app.test/",
            "scope": ["app.test"],
        })

        # Unrelated run events must never bleed into run-transitions.
        store.append("hunt.access_verified", {
            "run_id": "other-run",
            "identity": "eve",
            "tenant": "other-org",
            "evidence_sha256": "e" * 64,
        })

        # 0 verified live identities -> UNAUTH (even with configured jar).
        snap = build_access_graph(store, run_id, identities=jar)
        assert snap["access_mode"] == "UNAUTH"
        assert snap["authz_ready"] is False
        assert snap["configured_identities"] == ["alice", "bob"]
        assert snap["verified_identities"] == []
        assert snap["missing_preconditions"]

        # Anonymous 200 on public endpoint must NOT promote out of UNAUTH.
        _record_http(
            store, run_id, identity="anonymous", method="GET",
            url="https://app.test/public", status=200,
            evidence_sha256="0" * 64,
        )
        snap = build_access_graph(store, run_id, identities=jar)
        assert snap["access_mode"] == "UNAUTH"
        assert snap["verified_identities"] == []

        # 1 verified identity -> PARTIAL.
        _record_http(
            store, run_id, identity="alice", method="GET",
            url="https://app.test/api/me", status=200,
            headers={"X-CSRF-Token": "ignore-secret-value"},
            body=json.dumps({
                "user": {"id": "u-alice", "role": "member", "tenant_id": "org-a"},
            }),
            evidence_sha256="1" * 64,
        )
        snap = build_access_graph(store, run_id, identities=jar)
        assert snap["access_mode"] == "PARTIAL"
        assert snap["authz_ready"] is False
        assert snap["verified_identities"] == ["alice"]
        alice = snap["identities"]["alice"]
        assert alice["verified"] is True
        assert alice["tenant"] == "org-a"
        assert alice["role"] == "member"
        assert alice["actor_id"] == "u-alice"
        assert alice["csrf_headers"] == ["X-CSRF-Token"]

        # 2 verified identities in same tenant with zero owned resources -> still PARTIAL.
        store.append("hunt.access_verified", {
            "run_id": run_id,
            "identity": "bob",
            "tenant": "org-a",
            "role": "member",
            "actor_id": "u-bob",
            "evidence_sha256": "2" * 64,
        })
        snap = build_access_graph(store, run_id, identities=jar)
        assert snap["verified_identities"] == ["alice", "bob"]
        assert snap["access_mode"] == "PARTIAL"
        assert snap["authz_ready"] is False

        # Recording 1 owned resource promotes to RICH.
        store.append("hunt.resource_owned", {
            "run_id": run_id,
            "owner": "alice",
            "resource_id": "doc-101",
            "resource_type": "document",
            "url": "https://app.test/api/documents/doc-101",
            "researcher_created": False,
        })
        snap = build_access_graph(store, run_id, identities=jar)
        assert snap["access_mode"] == "RICH"
        assert snap["authz_ready"] is True
        assert snap["missing_preconditions"] == []
        assert len(snap["owned_resources"]) == 1
        assert snap["uncleaned_fixtures"] == []
        assert any(
            edge["source"] == "identity:alice" and edge["relation"] == "owns"
            for edge in snap["edges"]
        )

        # Typed dataclass projection check.
        typed = project_access_graph(store, run_id, identities=jar)
        assert isinstance(typed, AccessGraphSnapshot)
        assert isinstance(typed.identities["alice"], IdentityAccessState)
        assert isinstance(typed.owned_resources[0], OwnedResource)
    finally:
        jar.close()
        store.close()


def test_rich_via_distinct_tenants_and_auth_diff_events(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    run_id = "run-diff"
    store.append("hunt.started", {
        "run_id": run_id,
        "goal": "multi-tenant isolation",
        "target": "https://saas.test/",
        "scope": ["saas.test"],
    })
    store.append("identity.diff", {
        "run_id": run_id,
        "tool": "auth_diff",
        "method": "GET",
        "url": "https://saas.test/api/workspace",
        "identities": ["alice", "bob", "anonymous"],
        "responses": [
            {"identity": "alice", "status": 200, "success": True,
             "evidence_sha256": "a" * 64},
            {"identity": "bob", "status": 200, "success": True,
             "evidence_sha256": "b" * 64},
            {"identity": "anonymous", "status": 401, "success": False,
             "evidence_sha256": "c" * 64},
        ],
    })
    store.append("hunt.fact", {
        "run_id": run_id,
        "id": "f-alice",
        "kind": "fact",
        "text": "alice belongs to orgA",
        "identity": "alice",
        "conditions": {"tenant": "orgA", "role": "owner"},
        "evidence_sha256": "a" * 64,
    })
    store.append("hunt.fact", {
        "run_id": run_id,
        "id": "f-bob",
        "kind": "fact",
        "text": "bob belongs to orgB",
        "identity": "bob",
        "conditions": {"tenant": "orgB", "role": "admin"},
        "evidence_sha256": "b" * 64,
    })

    snap = build_access_graph(store, run_id)
    assert snap["access_mode"] == "RICH"
    assert snap["authz_ready"] is True
    assert snap["verified_identities"] == ["alice", "bob"]
    assert snap["tenants"] == ["orgA", "orgB"]
    assert snap["roles"] == ["admin", "owner"]
    assert "anonymous" not in snap["identities"]
    store.close()


def test_stale_session_detection_on_401_login_redirect_and_recovery(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    run_id = "run-stale"
    store.append("hunt.started", {
        "run_id": run_id, "target": "https://app.test/", "scope": ["app.test"],
    })
    # Seed initial 200 for alice and bob + owned resource -> RICH.
    _record_http(
        store, run_id, identity="alice", method="GET",
        url="https://app.test/api/me", status=200,
        evidence_sha256="a1" * 32,
    )
    _record_http(
        store, run_id, identity="bob", method="GET",
        url="https://app.test/api/me", status=200,
        evidence_sha256="b1" * 32,
    )
    store.append("hunt.resource_owned", {
        "run_id": run_id, "owner": "alice", "resource_id": "item-1",
        "researcher_created": False,
    })
    assert build_access_graph(store, run_id)["access_mode"] == "RICH"

    # A 403 forbidden response does NOT mark alice stale (expected authz denial).
    _record_http(
        store, run_id, identity="alice", method="GET",
        url="https://app.test/api/admin", status=403,
        evidence_sha256="a2" * 32,
    )
    snap_403 = build_access_graph(store, run_id)
    assert snap_403["stale_identities"] == []
    assert snap_403["access_mode"] == "RICH"

    # A 401 after an earlier 2xx marks alice stale and downgrades RICH -> PARTIAL.
    _record_http(
        store, run_id, identity="alice", method="GET",
        url="https://app.test/api/orders", status=401,
        evidence_sha256="a3" * 32,
    )
    # Citing an OLD 200 evidence hash in a later fact must NOT erase the newer 401 stale state.
    store.append("hunt.fact", {
        "run_id": run_id, "id": "late-fact", "kind": "fact",
        "text": "earlier profile check succeeded", "identity": "alice",
        "method": "GET", "endpoint": "GET https://app.test/api/me",
        "status": 200, "confidence": "observed",
        "evidence_sha256": "a1" * 32,
    })
    snap_401 = build_access_graph(store, run_id)
    assert snap_401["stale_identities"] == ["alice"]
    assert snap_401["verified_identities"] == ["bob"]
    assert snap_401["access_mode"] == "PARTIAL"
    assert snap_401["authz_ready"] is False
    assert snap_401["identities"]["alice"]["stale_reason"] == "http_401"

    # A login redirect (302 -> /login, or redirect followed to /login) marks bob stale -> UNAUTH.
    _record_http(
        store, run_id, identity="bob", method="GET",
        url="https://app.test/api/dashboard", status=200,
        final_url="https://app.test/login?next=/api/dashboard",
        evidence_sha256="b2" * 32,
    )
    snap_redir = build_access_graph(store, run_id)
    assert snap_redir["stale_identities"] == ["alice", "bob"]
    assert snap_redir["verified_identities"] == []
    assert snap_redir["access_mode"] == "UNAUTH"
    assert snap_redir["identities"]["bob"]["stale_reason"] == "login_redirect"

    # Re-verifying both identities clears stale state and restores RICH.
    _record_http(
        store, run_id, identity="alice", method="GET",
        url="https://app.test/api/me", status=200,
        evidence_sha256="a4" * 32,
    )
    store.append("hunt.access_verified", {
        "run_id": run_id, "identity": "bob", "status": 200,
        "evidence_sha256": "b3" * 32,
    })
    snap_recovered = build_access_graph(store, run_id)
    assert snap_recovered["stale_identities"] == []
    assert snap_recovered["verified_identities"] == ["alice", "bob"]
    assert snap_recovered["access_mode"] == "RICH"
    store.close()


def test_uncleaned_fixture_tracking_and_cleanup_resolution(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    run_id = "run-fixtures"
    store.append("hunt.started", {
        "run_id": run_id, "target": "https://app.test/", "scope": ["app.test"],
    })

    # Explicit researcher-created fixture with delete handle + one without delete handle.
    store.append("hunt.resource_owned", {
        "run_id": run_id,
        "owner": "alice",
        "resource_id": "proj-1",
        "resource_type": "project",
        "url": "https://app.test/api/projects/proj-1",
        "delete_endpoint": "DELETE https://app.test/api/projects/proj-1",
        "researcher_created": True,
    })
    store.append("hunt.resource_owned", {
        "run_id": run_id,
        "owner": "bob",
        "resource_id": "audit-1",
        "resource_type": "audit_entry",
        "url": "https://app.test/api/audits/audit-1",
        "researcher_created": True,
    })
    # Pre-existing seeded resource must NOT be flagged as uncleaned fixture.
    store.append("hunt.resource_owned", {
        "run_id": run_id,
        "owner": "alice",
        "resource_id": "seed-0",
        "researcher_created": False,
    })
    # Auto-detected POST -> 201 fixture creation.
    _record_http(
        store, run_id, identity="alice", method="POST",
        url="https://app.test/api/notes", status=201,
        headers={"Location": "/api/notes/note-77"},
        body=json.dumps({"id": "note-77", "title": "test fixture"}),
        evidence_sha256="c1" * 32,
    )

    snap = build_access_graph(store, run_id)
    uncleaned_ids = {item["resource_id"]: item for item in snap["uncleaned_fixtures"]}
    assert set(uncleaned_ids) == {"proj-1", "audit-1", "note-77"}
    assert uncleaned_ids["proj-1"]["cleanup_status"] == "manual_needed"
    assert uncleaned_ids["audit-1"]["cleanup_status"] == "no_delete_endpoint"
    assert uncleaned_ids["note-77"]["delete_endpoint"] == "DELETE https://app.test/api/notes/note-77"

    # Deleting proj-1 via DELETE 204 and note-77 via hunt.resource_cleaned resolves them.
    _record_http(
        store, run_id, identity="alice", method="DELETE",
        url="https://app.test/api/projects/proj-1", status=204,
        evidence_sha256="d1" * 32,
    )
    store.append("hunt.resource_cleaned", {
        "run_id": run_id, "resource_id": "note-77", "owner": "alice",
    })

    snap_after = build_access_graph(store, run_id)
    assert [item["resource_id"] for item in snap_after["uncleaned_fixtures"]] == ["audit-1"]
    assert snap_after["counts"]["owned_resources"] == 4
    assert snap_after["counts"]["uncleaned_fixtures"] == 1
    store.close()


def test_secret_redaction_never_leaks_cookies_tokens_or_passwords(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    run_id = "run-redaction"
    ident_path = _write_identities_file(tmp_path / "identities.json")
    file_jar = IdentityJar.load(ident_path)
    # Also test an in-memory IdentityJar constructed without .load().
    mem_jar = IdentityJar({
        "alice": Identity(
            name="alice",
            headers={"Authorization": "Bearer mem-alice-secret-token-xyz"},
            cookies={"sid": "mem-alice-cookie-secret-xyz"},
        ),
        "bob": Identity(
            name="bob",
            headers={"X-Auth-Token": "mem-bob-secret-token-uvw"},
            cookies={"sid": "mem-bob-cookie-secret-uvw"},
        ),
    })

    secrets = [
        "alice-secret-bearer-token-1234",
        "alice-secret-apikey-5678",
        "alice-secret-session-cookie-9999",
        "bob-secret-bearer-token-4321",
        "bob-secret-session-cookie-8888",
        "bob-secret-csrf-cookie-7777",
        "mem-alice-secret-token-xyz",
        "mem-alice-cookie-secret-xyz",
        "mem-bob-secret-token-uvw",
        "mem-bob-cookie-secret-uvw",
        "inline-leak-password-999",
        "qs-token-secret-444",
    ]
    try:
        _record_http(
            store, run_id, identity="alice", method="GET",
            url="https://app.test/api/me?token=qs-token-secret-444&view=full",
            status=200,
            headers={"Set-Cookie": "sid=mem-alice-cookie-secret-xyz"},
            evidence_sha256="e1" * 32,
        )
        store.append("hunt.access_verified", {
            "run_id": run_id,
            "identity": "bob",
            "tenant": "org-b password=inline-leak-password-999",
            "endpoint": "GET https://app.test/me?access_token=mem-bob-secret-token-uvw",
            "evidence_sha256": "e2" * 32,
        })
        store.append("hunt.resource_owned", {
            "run_id": run_id,
            "owner": "alice",
            "resource_id": "res-alice-secret-session-cookie-9999",
            "url": "https://app.test/items/1?api_key=alice-secret-apikey-5678",
            "delete_endpoint": "DELETE https://app.test/items/1",
            "researcher_created": True,
        })

        for jar in (file_jar, mem_jar):
            snap = build_access_graph(store, run_id, identities=jar)
            rendered = json.dumps(snap, sort_keys=True)
            summary = format_access_graph_summary(snap, max_chars=800)
            precond = check_authz_intent_precondition(snap, "IDOR", "cross-user check")
            combined = "\n".join([rendered, summary, json.dumps(precond)])
            for secret in secrets:
                assert secret not in combined, f"leaked secret: {secret}"
            assert snap["identities"]["alice"]["header_names"]
            assert snap["identities"]["alice"]["cookie_names"] == ["sid"]
            assert "token=[REDACTED]" in rendered or "token=%5BREDACTED%5D" in rendered
    finally:
        file_jar.close()
        store.close()


def test_wp1_precondition_evaluator():
    unauth = {"access_mode": "UNAUTH", "authz_ready": False,
              "verified_identities": [], "stale_identities": [],
              "missing_preconditions": ["verify >= 2 identities"]}
    partial = {"access_mode": "PARTIAL", "authz_ready": False,
               "verified_identities": ["alice"], "stale_identities": [],
               "missing_preconditions": ["verify second identity"]}
    stale = {"access_mode": "PARTIAL", "authz_ready": False,
             "verified_identities": ["bob"], "stale_identities": ["alice"],
             "missing_preconditions": ["re-verify alice"]}
    rich = {"access_mode": "RICH", "authz_ready": True,
            "verified_identities": ["alice", "bob"], "stale_identities": [],
            "missing_preconditions": []}

    # Non-authz intent is always ready even in UNAUTH.
    recon = check_authz_intent_precondition(unauth, "Recon root", "GET / and inspect links")
    assert recon["ready"] is True
    assert recon["requires_rich"] is False

    # Horizontal IDOR/BOLA/multi-tenant requires RICH.
    for title, instr in (
        ("Horizontal IDOR on orders", "GET /api/orders/2 as alice"),
        ("Check BOLA", "Access another user's invoice"),
        ("Multi-tenant isolation", "Test cross-tenant orgB access from orgA"),
        ("Compare actors", "Run auth_diff across users on /api/docs/1"),
    ):
        res_unauth = check_authz_intent_precondition(unauth, title, instr)
        assert res_unauth["ready"] is False
        assert res_unauth["requires_rich"] is True
        assert res_unauth["advisory"]
        assert res_unauth["recommended_first_step"]

        res_partial = check_authz_intent_precondition(partial, title, instr)
        assert res_partial["ready"] is False
        assert "second" in res_partial["recommended_first_step"].lower()

        res_stale = check_authz_intent_precondition(stale, title, instr)
        assert res_stale["ready"] is False
        assert "alice" in res_stale["recommended_first_step"]

        res_rich = check_authz_intent_precondition(rich, title, instr)
        assert res_rich["ready"] is True
        assert res_rich["requires_rich"] is True
        assert res_rich["advisory"] == ""


def test_format_access_graph_summary_is_compact_and_bounded():
    snapshot = {
        "access_mode": "RICH",
        "authz_ready": True,
        "verified_identities": ["alice", "bob", "charlie"],
        "stale_identities": [],
        "tenants": ["org-alpha", "org-beta"],
        "roles": ["admin", "member"],
        "owned_resources": [
            {"resource_id": "proj-1", "url": "https://app.test/projects/proj-1"},
            {"resource_id": "proj-2", "url": "https://app.test/projects/proj-2"},
        ],
        "uncleaned_fixtures": [{"resource_id": "proj-1"}],
        "missing_preconditions": ["something " + "x" * 300],
    }
    full = format_access_graph_summary(snapshot, max_chars=800)
    assert len(full) <= 800
    assert "access_mode=RICH" in full
    assert "authz_ready=true" in full
    assert "owned_resources=2" in full
    assert "uncleaned_fixtures=1" in full

    for cap in (0, 3, 25, 90, 200):
        bounded = format_access_graph_summary(snapshot, max_chars=cap)
        assert len(bounded) <= cap


def test_cli_access_graph_parser_and_cmd(tmp_path, capsys):
    db_path = tmp_path / "lasr.db"
    ident_path = _write_identities_file(tmp_path / "identities.json")
    store = EventStore(db_path)
    run_id = "cli-run"
    store.append("hunt.started", {
        "run_id": run_id, "target": "https://app.test/", "scope": ["app.test"],
    })
    store.append("hunt.access_verified", {
        "run_id": run_id, "identity": "alice", "tenant": "orgA",
        "evidence_sha256": "1" * 64,
    })
    store.append("hunt.access_verified", {
        "run_id": run_id, "identity": "bob", "tenant": "orgB",
        "evidence_sha256": "2" * 64,
    })
    store.append("hunt.resource_owned", {
        "run_id": run_id, "owner": "alice", "resource_id": "doc-cli-1",
        "url": "https://app.test/api/docs/doc-cli-1",
        "delete_endpoint": "DELETE https://app.test/api/docs/doc-cli-1",
        "researcher_created": True,
    })
    store.close()

    parser = argparse.ArgumentParser(prog="lasr")
    sub = parser.add_subparsers(dest="command", required=True)
    add_access_graph_parser(sub)

    args_json = parser.parse_args([
        "access-graph", "--db", str(db_path),
        "--run-id", run_id, "--identities", str(ident_path), "--json",
    ])
    cmd_access_graph(args_json)
    out_json = capsys.readouterr().out
    data = json.loads(out_json)
    assert data["run_id"] == run_id
    assert data["access_mode"] == "RICH"
    assert data["authz_ready"] is True
    assert len(data["uncleaned_fixtures"]) == 1
    assert "alice-secret-bearer-token-1234" not in out_json
    assert "bob-secret-session-cookie-8888" not in out_json

    args_text = parser.parse_args([
        "access-graph", "--db", str(db_path), "--run-id", run_id,
    ])
    cmd_access_graph(args_text)
    out_text = capsys.readouterr().out
    assert "Access Graph: run=cli-run" in out_text
    assert "access_mode=RICH" in out_text
    assert "doc-cli-1" in out_text


def test_team_planner_snapshot_and_wp1_advisory_integration(tmp_path):
    class AuthServer(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            auth = self.headers.get("Authorization") or ""
            if self.path == "/api/me":
                if "alice-secret" in auth:
                    body = json.dumps({
                        "user": {"id": "a1", "role": "member", "tenant_id": "orgA"},
                    }).encode()
                    self.send_response(200)
                elif "bob-secret" in auth:
                    body = json.dumps({
                        "user": {"id": "b1", "role": "member", "tenant_id": "orgB"},
                    }).encode()
                    self.send_response(200)
                else:
                    body = b'{"error":"unauthorized"}'
                    self.send_response(401)
            else:
                body = b'{"ok":true}'
                self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: ANN002
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), AuthServer)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    ident_path = _write_identities_file(tmp_path / "identities.json")
    store = EventStore(tmp_path / "lasr.db")
    try:
        # 1. Without identities or access events, snapshot omits access_graph (0 overhead).
        plain_engine = TeamEngine(
            ScriptedProvider(responses=[text_response("noop")], model="p"),
            ScriptedProvider(responses=[text_response("noop")], model="w"),
            EventStore(tmp_path / "plain.db"),
            HuntConfig(goal="recon", target=base, workspace=tmp_path / "ws-plain", mode="team"),
        )
        plain_snap = json.loads(plain_engine._state_snapshot())
        assert "access_graph" not in plain_snap
        plain_engine.store.close()

        # 2. With identities configured, planner sees UNAUTH -> WP-1 advisory -> RICH transition.
        planner = ScriptedProvider(responses=[
            tool_call_response("add_intent", {
                "title": "Test horizontal IDOR on /api/docs",
                "instruction": "Compare GET /api/docs/1 across alice and bob",
                "reason": "check multi-tenant doc isolation",
            }, call_id="p1"),
            tool_call_response("add_intent", {
                "title": "Verify alice and bob sessions",
                "instruction": f"GET {base}/api/me as alice and bob",
                "reason": "establish access_mode=RICH",
            }, call_id="p2"),
            text_response("queued"),
            tool_call_response("conclude", {"summary": "done"}, call_id="p3"),
        ], model="planner")
        worker = ScriptedProvider(responses=[
            tool_call_response("add_note", {"text": "deferred horizontal probe"}, call_id="w1"),
            text_response("done 1"),
            tool_call_response("http_request", {
                "method": "GET", "url": f"{base}/api/me", "identity": "alice",
            }, call_id="w2"),
            tool_call_response("http_request", {
                "method": "GET", "url": f"{base}/api/me", "identity": "bob",
            }, call_id="w3"),
            tool_call_response("add_note", {"text": "verified alice and bob"}, call_id="w4"),
            text_response("done 2"),
        ], model="worker")

        config = HuntConfig(
            goal="verify multi-tenant isolation",
            target=base,
            workspace=tmp_path / "ws",
            mode="team",
            workers=1,
            max_rounds=2,
            identities_path=ident_path,
            snapshot_char_cap=12_000,
        )
        engine = TeamEngine(planner, worker, store, config)
        summary = engine.run()
        assert summary.status == "finished"

        # Round 1 planner snapshot showed UNAUTH and redacted all secrets.
        round1_msg = planner.calls[0]["messages"][1]["content"]
        assert '"access_mode": "UNAUTH"' in round1_msg
        assert "alice-secret-bearer-token-1234" not in round1_msg
        assert "bob-secret-session-cookie-8888" not in round1_msg

        # Round 1 IDOR add_intent returned non-breaking WP-1 advisory and recorded event.
        advisories = [
            e.payload for e in store.list_events(limit=500)
            if e.event_type == "hunt.access_advisory"
        ]
        assert len(advisories) == 1
        assert advisories[0]["ready"] is False
        assert advisories[0]["access_mode"] == "UNAUTH"

        # After workers verified alice (orgA) and bob (orgB), round 2 snapshot shows RICH.
        round2_snap = json.loads(engine._state_snapshot())
        assert round2_snap["access_graph"]["access_mode"] == "RICH"
        assert round2_snap["access_graph"]["authz_ready"] is True
        assert round2_snap["access_graph"]["verified_identities"] == ["alice", "bob"]
    finally:
        store.close()
        server.shutdown()
        server.server_close()
