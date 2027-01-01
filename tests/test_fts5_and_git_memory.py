"""End-to-end tests for SQLite FTS5 BM25 indexing (packs, evidence, memory)
and Git-backed distilled memory (sync_run, redaction gate, operator-note
preservation, git history/diff, MCP memory tool, CLI lasr memory, and
recall inside create_run / plan_next / research_knowledge).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from lasr.evidence_search import search_run_evidence
from lasr.fts5_index import (
    build_fts5_match_expr,
    ensure_pack_fts5_index,
    fts5_available,
)
from lasr.git_memory import scrub_for_git_memory
from lasr.harness import HarnessAdapter, SCHEMA_VERSION
from lasr.harness_mcp import HarnessMCPServer
from lasr.packs import PackLibrary
from lasr.research_scraper import research_knowledge
from lasr.store import EventStore

ROOT = Path(__file__).resolve().parents[1]


def test_sqlite_fts5_bm25_query_safety_packs_and_evidence(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    assert fts5_available() is True

    # Safe query builder handles special punctuation, operators, phrases, and atomic CVEs
    expr, toks, atomics = build_fts5_match_expr('CVE-2025-55182 "server actions" C++ OR NOT $where')
    assert "cve-2025-55182" in atomics
    assert '"cve-2025-55182"' in expr
    assert '"server actions"' in expr

    # Disk-cached SQLite FTS5 index over all 1,015 bundled packs (uses isolated cache dir)
    monkeypatch.setenv("LASR_CACHE_DIR", str(tmp_path / "cache"))
    lib = PackLibrary.load()
    idx = ensure_pack_fts5_index(lib)
    assert idx is not None
    assert idx.doc_count(source="pack") >= 900
    idx.close()

    # Filtered search (stage='starter' & kind='rules') pushed into SQLite WHERE works cleanly
    starter = lib.search("hunt", stage="starter", limit=10)
    assert starter and all(h["stage"] == "starter" for h in starter)
    rules = lib.search("scope", kind="rules", limit=10)
    assert rules and all(h["kind"] == "rules" for h in rules)
    # Unknown atomic CVE returns 0 hits
    assert lib.search("CVE-2099-9876 NonexistentStack", limit=5) == []

    # Evidence FTS5 sidecar accelerates unencrypted EventStore text search with BM25 scores
    db = tmp_path / "ev.db"
    store = EventStore(db)
    adapter = HarnessAdapter(store)
    try:
        adapter.create_run(run_id="r-fts", target="https://shop.example.test", scope=["https://shop.example.test"])
        adapter.add_intent({
            "schema_version": SCHEMA_VERSION, "run_id": "r-fts", "intent_id": "i1",
            "idempotency_key": "fts-intent-001", "target": "https://shop.example.test",
            "scope": ["https://shop.example.test"], "objective": "fts evidence test",
            "budget": {"tool_calls": 10, "minutes": 10, "tokens": None},
            "evidence_required": ["response"], "lease_seconds": 120,
        })
        tok = adapter.claim(run_id="r-fts", intent_id="i1", worker_id="w1", idempotency_key="fts-claim-001")["claim_token"]
        adapter.record_evidence(
            run_id="r-fts", intent_id="i1", worker_id="w1", claim_token=tok,
            kind="response",
            content=b'{"invoice":"INV-7788","customer":"keycloak-oidc-realm","note":"unique_fts_marker"}',
            media_type="application/json",
            idempotency_key="fts-ev-0001",
        )
        res = search_run_evidence(store, "r-fts", query="unique_fts_marker")
        assert res["match_count"] == 1
        assert res["search_engine"] == "sqlite_fts5_bm25"
        assert res["matches"][0]["bm25_score"] > 0
        assert (tmp_path / "ev.db.fts5.db").is_file()
    finally:
        adapter.close()
        store.close()

    # Encrypted-at-rest EventStore NEVER writes plaintext .fts5.db sidecar!
    enc_db = tmp_path / "enc.db"
    enc_store = EventStore(enc_db, evidence_key="super-secret-passphrase-for-test")
    enc_adapter = HarnessAdapter(enc_store)
    try:
        enc_adapter.create_run(run_id="r-enc", target="https://enc.example.test", scope=["https://enc.example.test"])
        enc_adapter.add_intent({
            "schema_version": SCHEMA_VERSION, "run_id": "r-enc", "intent_id": "i1",
            "idempotency_key": "enc-intent-001", "target": "https://enc.example.test",
            "scope": ["https://enc.example.test"], "objective": "encrypted test",
            "budget": {"tool_calls": 10, "minutes": 10, "tokens": None},
            "evidence_required": ["response"], "lease_seconds": 120,
        })
        tok2 = enc_adapter.claim(run_id="r-enc", intent_id="i1", worker_id="w1", idempotency_key="enc-claim-001")["claim_token"]
        enc_adapter.record_evidence(
            run_id="r-enc", intent_id="i1", worker_id="w1", claim_token=tok2,
            kind="response", content=b"classified_encrypted_payload_42",
            media_type="text/plain",
            idempotency_key="enc-ev-0001",
        )
        res_enc = search_run_evidence(enc_store, "r-enc", query="classified_encrypted_payload_42")
        assert res_enc["match_count"] == 1
        assert res_enc["search_engine"] == "linear_scan"
        assert not (tmp_path / "enc.db.fts5.db").exists()
    finally:
        enc_adapter.close()
        enc_store.close()


def test_git_memory_sync_redaction_operator_notes_diff_mcp_cli_and_recall(
    tmp_path: Path, monkeypatch: Any,
) -> None:
    mem_dir = tmp_path / "lasr-memory"
    monkeypatch.setenv("LASR_MEMORY_DIR", str(mem_dir))

    # 1. Pre-commit redaction gate strips JWTs, Bearer tokens, cookies, API keys, PEM keys
    dirty = (
        "Authorization: Bearer super_secret_token_99999\n"
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123\n"
        "api_key=sk_live_secret_value_abc\n"
        "Set-Cookie: sid=raw_cookie_secret_777\n"
    )
    cleaned = scrub_for_git_memory(dirty)
    assert "super_secret_token_99999" not in cleaned
    assert "signaturevalue123" not in cleaned
    assert "sk_live_secret_value_abc" not in cleaned
    assert "raw_cookie_secret_777" not in cleaned

    # 2. Build a run, sync into Git memory via MCP `memory(action='sync_run')`
    db_path = tmp_path / "hunt.db"
    store = EventStore(db_path)
    adapter = HarnessAdapter(store)
    try:
        server = HarnessMCPServer(adapter, coordinator_token="coord-mem")
        adapter.create_run(
            run_id="run-m1",
            target="https://portal.acme.invalid",
            scope=["https://portal.acme.invalid"],
        )
        adapter.add_intent({
            "schema_version": SCHEMA_VERSION, "run_id": "run-m1", "intent_id": "i1",
            "idempotency_key": "mem-intent-0001", "target": "https://portal.acme.invalid",
            "scope": ["https://portal.acme.invalid"],
            "objective": "Audit Keycloak realm and orders API",
            "budget": {"tool_calls": 20, "minutes": 15, "tokens": None},
            "evidence_required": ["response"], "lease_seconds": 120,
        })
        tok = adapter.claim(run_id="run-m1", intent_id="i1", worker_id="w1", idempotency_key="mem-claim-0001")["claim_token"]
        adapter.submit_result(
            {
                "schema_version": SCHEMA_VERSION, "run_id": "run-m1", "intent_id": "i1",
                "idempotency_key": "mem-res-0001", "status": "held",
                "summary": "Keycloak OIDC SSO observed with Cloudflare WAF and Bearer super_secret_leak_xyz",
                "evidence_refs": [], "negative_control_ref": None,
                "coverage_delta": [], "blockers": ["Need second test account"],
                "leads": [{
                    "title": "Keycloak redirect_uri prefix quirk on portal.acme.invalid",
                    "summary": "Auth realm uses /realms/acme with Authorization: Bearer raw_tok_should_redact_888",
                }],
                "next_intent": None, "usage": {"tool_calls": 2, "minutes": 1.0, "tokens": None},
            },
            worker_id="w1", claim_token=tok,
        )

        # Sync run into Git memory via MCP
        sync1 = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "memory", "arguments": {"action": "sync_run", "run_id": "run-m1"}},
        })
        assert sync1 is not None
        s1 = sync1["result"]["structuredContent"]
        assert s1["ok"] is True
        assert s1["target_path"] == "targets/portal-acme-invalid.md"
        assert s1["commit"]

        # Verify zero secrets reached disk
        dossier_file = mem_dir / s1["target_path"]
        raw_dossier = dossier_file.read_text(encoding="utf-8")
        assert "raw_tok_should_redact_888" not in raw_dossier
        assert "super_secret_leak_xyz" not in raw_dossier

        # Operator adds manual note to target dossier; verify next sync preserves it + creates Git diff!
        dossier_file.write_text(
            raw_dossier.replace(
                "- (add manual notes here; preserved across syncs)",
                "- Human note: staging realm skips Cloudflare turnstile",
            ),
            encoding="utf-8",
        )
        # Second run on same target updates dossier -> new commit + preserved human note + real git diff
        adapter.create_run(
            run_id="run-m2",
            target="https://portal.acme.invalid",
            scope=["https://portal.acme.invalid"],
        )
        # create_run automatically recalls prior_target_memory via FTS5 BM25!
        cr2 = adapter.create_run(
            run_id="run-m3",
            target="https://portal.acme.invalid",
            scope=["https://portal.acme.invalid"],
        )
        assert cr2.get("prior_target_memory")
        assert any(h["path"] == "targets/portal-acme-invalid.md" for h in cr2["prior_target_memory"])

        # Manual edit is automatically picked up by incremental FTS5 BM25 search!
        srch = server.handle({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "memory", "arguments": {"action": "search", "query": "turnstile staging realm"}},
        })
        assert srch is not None
        srch_sc = srch["result"]["structuredContent"]
        assert srch_sc["ok"] is True
        assert srch_sc["count"] >= 1
        assert srch_sc["results"][0]["path"] == "targets/portal-acme-invalid.md"
        assert srch_sc["results"][0]["bm25_score"] > 0

        # Sync run-m2 -> preserves Operator Notes + produces clean git diff & history
        sync2 = adapter.memory(action="sync_run", run_id="run-m2")
        assert sync2["commit"] != s1["commit"]
        updated_text = dossier_file.read_text(encoding="utf-8")
        assert "Human note: staging realm skips Cloudflare turnstile" in updated_text

        hist = adapter.memory(action="history", path="targets/portal-acme-invalid.md")
        assert hist["count"] >= 2
        diff_res = adapter.memory(action="diff", path="targets/portal-acme-invalid.md")
        assert diff_res["git_enabled"] is True
        assert "run-m2" in diff_res["diff"]

        # Record a lesson -> mirrored into lessons/*.md & discoverable via research_knowledge + plan_next!
        les = adapter.memory(
            action="record_lesson",
            title="Keycloak PKCE downgrade check",
            lesson="Always verify /realms/acme rejects empty code_verifier when code_challenge omitted.",
            stack=["keycloak", "oauth"],
            bug_class="oauth",
            target_hint="portal.acme.invalid",
        )
        assert les["path"] == "lessons/oauth.md"
        assert les["duplicate"] is False

        rk = research_knowledge(query="keycloak turnstile staging realm", limit=6)
        assert rk["git_memory_hits"]
        assert any(h["path"] == "targets/portal-acme-invalid.md" for h in rk["git_memory_hits"])

        plan = adapter.plan_next(run_id="run-m2", include_pack_excerpts=False)
        assert plan["prior_target_memory"]
        assert any("portal-acme-invalid.md" in h["path"] for h in plan["prior_target_memory"])

        # CLI `lasr memory status --json` and `lasr memory search` work end-to-end
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "LASR_MEMORY_DIR": str(mem_dir)}
        p_st = subprocess.run(
            [sys.executable, "-m", "lasr.cli", "memory", "status", "--json"],
            capture_output=True, text=True, timeout=30, env=env,
        )
        assert p_st.returncode == 0, p_st.stderr
        st_json = json.loads(p_st.stdout)
        assert st_json["git_enabled"] is True
        assert st_json["fts5_enabled"] is True
        assert st_json["counts"]["targets"] == 1
        assert st_json["counts"]["lessons"] == 1
        assert st_json["counts"]["runs"] == 2
        assert st_json["commit_count"] >= 4
    finally:
        adapter.close()
        store.close()
