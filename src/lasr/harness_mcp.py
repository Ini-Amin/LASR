"""Stdio JSON-RPC MCP server: a thin wrapper over HarnessAdapter.

No external dependencies. One JSON-RPC message per line on stdin/stdout.
Claim tokens are returned only by the claim tool to its caller; status and
coverage projections never contain lease tokens.
"""
from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any, TextIO

from .coverage import TEST_CLASSES
from .harness import (COVERAGE_STATUSES, EVIDENCE_KINDS, HarnessAdapter,
                      HarnessConflict, HarnessError, HarnessScopeError,
                      runtime_build_info, scope_entry_allowed)
from .harness_observation import ALLOWED_METHODS
from .kill_switch import KillSwitchActive
from .leases import LeaseConflict
from .output import frame_untrusted
from .store import EventStore, IdempotencyConflict

PROTOCOL_VERSION = "2024-11-05"
_BUILD = runtime_build_info()
SERVER_INFO = {
    "name": "lasr-harness",
    "version": _BUILD["version"],
    "lasr_version": _BUILD["lasr_version"],
    "git_commit": _BUILD["git_commit"],
    "started_at": _BUILD["started_at"],
    "pid": _BUILD["pid"],
}
INSTRUCTIONS = (
    "LASR v0.7.0 harness MCP server (52 tools). The host agent is the brain; "
    "LASR owns frozen scope, claim leases, EventStore evidence, verifiers, "
    "and the deterministic finding gate (with auto OWASP/CWE/WSTG taxonomy). "
    "Coordinator tools (create_run, create_campaign, add_intent, "
    "add_intents_batch, reopen, record_finding) require coordinator_token "
    "from <db>.coordinator_token (mode 600); on a --bound-run or "
    "--local-coordinator session the token may be omitted and is filled "
    "server-side. After calling claim() on this MCP server, claim_token is "
    "also cached in process memory for the same (run_id, intent_id, worker_id) "
    "so subsequent worker calls in the same session may omit claim_token. "
    "Operational rules: "
    "(1) Fast start: pass auto_claim_worker='<worker>' on create_run to freeze "
    "scope, create an initial exploration intent, claim it, and auto-cache "
    "claim_token in one call. For follow-up work, split hypotheses into focused "
    "intents via add_intent / add_intents_batch (from_sitemap_untested=true or "
    "from_correlate_leads=true, which auto-skip TTDA-quarantined hosts) instead "
    "of reopening one intent repeatedly; send incremental usage_delta and set "
    "allow_over_budget=true on held/blocked handoffs. "
    "(2) Depth floor before closing held: map stack & surface first using "
    "research_knowledge (set allow_online=true or pass urls when local packs "
    "lack a stack), match_components (fingerprint EventStore/manifests -> "
    "offline/OSV CVEs), analyze_js (discover_chunks=true), audit_web_hygiene, "
    "audit_schema (execute_recipes=true for safe coverage gaps), and sitemap. "
    "Batch multi-path API probes via run_probe_recipe (1..20 steps, session_id, "
    "headers, diffs) instead of dropping into ad-hoc /tmp Python scripts. "
    "(3) Human-auth handoff & stop-loss: never loop headless login or try to "
    "automate interactive anti-bot/SSO gates. After 2 failed headless login "
    "attempts or 2 consecutive zero-evidence rounds on one hypothesis, stop and "
    "print the exact 'lasr sessions capture --url <login_url> --session-id actorA "
    "--db <db> --run-id <run_id>' command for the operator (visible browser, ~20s), "
    "or pivot to another in-scope surface. "
    "(4) If observe_http returns waf_blocked=true (DataDome/Cloudflare/Akamai), "
    "do NOT record it as an application negative: retry with "
    "tls_impersonate='chrome' + include_lasr_headers=false, or run authenticated / "
    "TLS-bound multi-step flows directly inside LASR's shared Camoufox via "
    "observe_browser (actions: run_flow, fetch, select, wait_for, cookies, "
    "sync_session {direction:'export'|'import', session_id, actor?, headers?}, "
    "isolated actor='alice'/'bob') and immediately export the live session to "
    "HTTP verifiers via sync_session so response bodies & evidence land in "
    "EventStore, search_evidence, export_har, and sitemap. "
    "(5) Use follow_redirects=false on observe_http when inspecting endpoints "
    "that redirect to out-of-scope hosts (e.g. SSO/registration). "
    "(6) Prefer built-in verifiers (replay_matrix, verify_write_restore, "
    "diff_evidence, verify_workflow, race_check, run_probe_recipe, auth_audit, "
    "audit_compliance, audit_web_hygiene, poll_mailbox, track_marker, "
    "correlate_leads, search_evidence, export_har, export_poc); ingest any "
    "external HAR or browser storageState via import_session."
)


def _tool(name: str, description: str, properties: dict[str, Any],
          required: list[str]) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
    }


_STR = {"type": "string"}
_OBJ = {"type": "object"}
_BOOL = {"type": "boolean"}
_COVERAGE_ITEM = {
    "type": "object",
    "description": "Structured coverage entry verified against intent scope.",
    "properties": {
        "host": {"type": "string", "description": "In-scope host (e.g. api.example.com)"},
        "method": {"type": "string", "enum": sorted(ALLOWED_METHODS), "default": "GET"},
        "path": {"type": "string", "description": "Normalized URL path (e.g. /v1/orders)", "default": "/"},
        "test_class": {"type": "string", "enum": sorted(TEST_CLASSES)},
        "status": {"type": "string", "enum": list(COVERAGE_STATUSES), "default": "tested"},
        "note": {"type": "string"},
    },
    "required": ["host", "test_class"],
}
_USAGE_OBJ = {
    "type": "object",
    "description": (
        "Self-reported worker usage (cumulative for the CURRENT attempt only; "
        "LASR separately tracks measured_usage). Use usage_delta instead for "
        "incremental updates without manual addition."
    ),
    "properties": {
        "tool_calls": {"type": "integer", "minimum": 0},
        "minutes": {"type": "number", "minimum": 0},
        "tokens": {"type": ["integer", "null"], "minimum": 0},
    },
}
_LEAD_OBJ = {
    "type": "object",
    "description": "Structured discovery/lead preserved across any result status (including blocked/held).",
    "properties": {
        "title": _STR,
        "summary": _STR,
        "category": _STR,
        "severity_hint": {
            "type": "string",
            "enum": ["info", "low", "medium", "high", "critical"],
        },
        "evidence_ref": {"type": "string", "description": "Optional sha256:<hex> evidence ref"},
        "next_step": _STR,
    },
    "required": ["title", "summary"],
}
_EVIDENCE_ITEM_OBJ = {
    "type": "object",
    "description": "Inline evidence item stored atomically by complete_intent.",
    "properties": {
        "kind": {"type": "string", "enum": list(EVIDENCE_KINDS)},
        "content_text": _STR,
        "content_base64": _STR,
        "media_type": _STR,
        "idempotency_key": _STR,
    },
    "required": ["kind"],
}
_RESULT_PACKET_SCHEMA = {
    "type": "object",
    "properties": {
        "schema_version": _STR, "run_id": _STR, "intent_id": _STR,
        "idempotency_key": _STR,
        "status": {"type": "string", "enum": ["confirmed", "held", "rejected", "blocked"]},
        "summary": _STR,
        "evidence_refs": {"type": "array", "items": _STR},
        "negative_control_ref": {"type": ["string", "null"]},
        "coverage_delta": {"type": "array", "items": _COVERAGE_ITEM},
        "blockers": {"type": "array", "items": _STR},
        "leads": {"type": "array", "items": _LEAD_OBJ},
        "next_intent": {"type": ["string", "null"]},
        "usage": _USAGE_OBJ,
        "usage_delta": _USAGE_OBJ,
        "usage_scope": {"type": "string", "enum": ["attempt", "run"],
                        "default": "attempt",
                        "description": "attempt (default) = usage cumulative per attempt; run = usage cumulative across all attempts"},
        "allow_over_budget": {
            **_BOOL,
            "default": False,
            "description": "Set true on held/blocked handoff to close cleanly even if budget was exceeded.",
        },
    },
}
_FINDING_OBJ = {
    "type": "object",
    "description": "Finding candidate validated against EventStore provenance.",
    "properties": {
        "finding_id": _STR,
        "title": _STR,
        "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
        "description": _STR,
        "verification_method": _STR,
        "evidence_ref": {"type": "string", "description": "sha256:<hex> from observe_http"},
        "evidence_quote": {"type": "string", "description": "Verbatim substring from target response body"},
        "negative_control_ref": {"type": "string", "description": "Distinct sha256:<hex> negative control from observe_http"},
        "proof_level": {"type": "integer", "default": 3},
        "caller_privilege": _STR,
        "upstream_verified": _BOOL,
        "stubbed_components": {"type": "array", "items": _STR},
        "cvss_vector": _STR,
        "cwe_ids": {"type": "array", "items": _STR},
    },
    "required": ["finding_id", "title", "verification_method", "evidence_ref",
                 "evidence_quote", "negative_control_ref"],
}
TOOLS = [
    _tool("create_run",
          "Create a harness run and freeze its scope. Optionally pass "
          "auth_hosts (login-only IdP/SSO hostnames allowed for browser "
          "session acquisition, never active probing) and auto_claim_worker "
          "to create explore-1, claim it, and cache claim_token in one call.",
          {"run_id": _STR, "target": _STR,
           "scope": {"type": "array", "items": _STR}, "budget": _OBJ,
           "auth_hosts": {"type": "array", "items": _STR},
           "auto_claim_worker": _STR,
           "auto_intent_id": _STR,
           "auto_objective": _STR,
           "auto_budget": _OBJ,
           "auto_lease_seconds": {"type": "integer"},
           "coordinator_token": _STR},
          ["run_id", "target", "scope"]),
    _tool("add_intent", "Add an intent from a task packet object.",
          {"packet": _OBJ, "coordinator_token": _STR}, ["packet"]),
    _tool("claim", "Claim an intent; returns the fencing token to caller.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "idempotency_key": _STR, "lease_seconds": {"type": "integer"},
           "claim_token": _STR},
          ["run_id", "intent_id", "worker_id", "idempotency_key"]),
    _tool("heartbeat",
          "Renew a claim lease and report usage (or incremental usage_delta) "
          "and coverage_delta (each coverage item requires host and test_class; "
          "entries inside run_scope are accepted even outside narrow intent_scope).",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "idempotency_key": _STR, "usage": _USAGE_OBJ,
           "usage_delta": _USAGE_OBJ,
           "usage_scope": {"type": "string", "enum": ["attempt", "run"],
                           "default": "attempt",
                           "description": "attempt = usage is cumulative for the current attempt; run = usage is cumulative across all attempts of the intent (converted server-side)"},
           "coverage_delta": {"type": "array", "items": _COVERAGE_ITEM},
           "lease_seconds": {"type": "integer"}},
          ["run_id", "intent_id", "worker_id",
           "idempotency_key"]),
    _tool("record_evidence",
          "Store worker-supplied evidence bytes (base64 or UTF-8 text). "
          "Provenance stays agent-controlled (use observe_http for external "
          "HTTP observation evidence).",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS)},
           "idempotency_key": _STR,
           "content_base64": _STR, "content_text": _STR,
           "media_type": _STR},
          ["run_id", "intent_id", "worker_id", "kind",
           "idempotency_key"]),
    _tool("observe_http",
          "LASR performs a bounded HTTP request (GET/HEAD/POST/PUT/PATCH/"
          "DELETE/OPTIONS) inside frozen run & intent scope with optional "
          "body, stateful session_id cookie jar, caller User-Agent, "
          "non-secret auth_fingerprints, operator proxy, and bounded retries.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "url": _STR,
           "idempotency_key": {
               "type": "string",
               "description": "Optional replay key (auto-generated if omitted)"},
           "method": {"type": "string", "enum": sorted(ALLOWED_METHODS), "default": "GET"},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "headers": _OBJ,
           "body": {"type": "string", "description": "UTF-8 request body"},
           "json_body": {"description": "JSON-serializable request body (sets Content-Type if unset)"},
           "body_base64": {"type": "string", "description": "Base64-encoded binary request body"},
           "multipart": {
               "type": "object",
               "description": "multipart/form-data payload: {fields?: {...}, files?: [{name, filename, content_type?, content_text?|content_base64?}]}",
           },
           "session_id": {"type": "string", "description": "Stateful cookie-jar session id (e.g. alice, bob)"},
           "clear_session": _BOOL,
           "identity_label": {"type": "string", "description": "Non-secret actor label recorded alongside auth_fingerprints"},
           "follow_redirects": {"type": "boolean", "default": True},
           "include_lasr_headers": {"type": "boolean", "default": True},
           "retries": {"type": "integer", "minimum": 0, "maximum": 5},
           "proxy_url": {"type": "string", "description": "Optional operator proxy URL (http/https/socks5)"},
           "tls_impersonate": {
               "type": "string",
               "description": "Optional browser TLS/HTTP2 fingerprint profile via curl_cffi (e.g. chrome, firefox, safari)",
           },
           "chunked_body": {"type": "boolean", "default": False,
                            "description": "Send body with chunked transfer framing via curl_cffi (parser-differential probing)"},
           "timeout": {"type": "number"},
           "max_bytes": {"type": "integer"}},
          ["run_id", "intent_id", "worker_id", "url"]),
    _tool("submit_result",
          "Submit a result packet for a claimed intent. packet.coverage_delta "
          "items require host and test_class.",
          {"packet": _RESULT_PACKET_SCHEMA,
           "worker_id": _STR, "claim_token": _STR},
          ["packet", "worker_id"]),
    _tool("release_claim",
          "Cleanly release an active lease back to pending so another worker can claim it immediately.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "reason": _STR, "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id"]),
    _tool("complete_intent",
          "Atomically pre-validate claim/budget/evidence_required, record inline evidence_items, "
          "submit the result packet, and release the lease.",
          {"packet": _RESULT_PACKET_SCHEMA,
           "worker_id": _STR, "claim_token": _STR,
           "evidence_items": {"type": "array", "items": _EVIDENCE_ITEM_OBJ}},
          ["packet", "worker_id"]),
    _tool("reopen", "Reopen a held/blocked intent, or a stuck running intent with force=True (coordinator).",
          {"run_id": _STR, "intent_id": _STR, "reason": _STR,
           "idempotency_key": _STR, "coordinator": _STR,
           "force": {**_BOOL, "default": False},
           "coordinator_token": _STR},
          ["run_id", "intent_id", "reason", "idempotency_key"]),
    _tool("record_finding",
          "Coordinator finding gate for a confirmed intent outcome. "
          "Computes proof_level deterministically from EventStore provenance.",
          {"run_id": _STR, "intent_id": _STR, "finding": _FINDING_OBJ,
           "idempotency_key": _STR, "coordinator_token": _STR},
          ["run_id", "intent_id", "finding", "idempotency_key"]),
    _tool("status", "Run status projection (measured + self-reported); never contains claim tokens.",
          {"run_id": _STR}, ["run_id"]),
    _tool("coverage", "Coverage matrix projection for a run (measured + self-reported).",
          {"run_id": _STR}, ["run_id"]),
    _tool("list_runs",
          "List all harness runs in EventStore with counts, confirmed findings, leads, and observations.",
          {}, []),
    _tool("get_evidence",
          "Read back an evidence blob for a run (SHA-256 verified, provenance + bounded slice, "
          "unwraps HTTP observation body when unwrap_body=True). Tagged _untrusted for nonce framing.",
          {"run_id": _STR, "evidence_ref": _STR,
           "offset": {"type": "integer", "minimum": 0, "default": 0},
           "max_bytes": {"type": "integer", "minimum": 1, "default": 16384},
           "unwrap_body": {**_BOOL, "default": True},
           "step_index": {"type": "integer", "minimum": 0},
           "step_name": _STR},
          ["run_id", "evidence_ref"]),
    _tool("export_report",
          "Export a redacted report over a harness run (markdown, json, or sarif).",
          {"run_id": _STR,
           "format": {"type": "string", "enum": ["markdown", "json", "sarif"], "default": "markdown"}},
          ["run_id"]),
    _tool("export_bundle",
          "Export a portable self-verifying JSON audit bundle for a run (zero claim tokens, "
          "zero raw secrets, full evidence SHA-256 + provenance manifest).",
          {"run_id": _STR}, ["run_id"]),
    _tool("create_campaign",
          "Create a multi-host swarm campaign (coordinator): ranks targets by ROI, "
          "groups hosts, freezes Harness runs, and seeds worker intents from templates.",
          {"campaign_id": _STR,
           "targets": {"type": "array", "description": "Host strings or {host, scope?, signals?} objects"},
           "templates": {"type": "array", "items": _STR,
                         "description": "Optional worker templates (recon_surface, authz_idor, business_logic, identity_sso, mobile_apk, whitebox_re)"},
           "budget_per_intent": _OBJ,
           "group_size": {"type": "integer", "minimum": 1, "maximum": 10},
           "one_run_per_host": _BOOL,
           "lease_seconds": {"type": "integer", "minimum": 30, "maximum": 86400},
           "coordinator_token": _STR},
          ["campaign_id", "targets"]),
    _tool("campaign_status",
          "Aggregate multi-run campaign status, completion %, confirmed findings, "
          "cross-slice promoted leads, and starved hosts.",
          {"campaign_id": _STR}, ["campaign_id"]),
    _tool("research_knowledge",
          "Local-first security research over bundled 289-item packs and local scraped "
          "writeup cache, with optional SSRF-safe live writeup/advisory fallback "
          "(GHSA/NVD/URL). Output is nonce-framed untrusted reference data.",
          {"query": _STR,
           "allow_online": {**_BOOL, "default": False},
           "force_online": {**_BOOL, "default": False},
           "urls": {"type": "array", "items": _STR},
           "save_scraped": {**_BOOL, "default": False},
           "pack": _STR,
           "domain": _STR,
           "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 8}},
          ["query"]),
    _tool("race_check",
          "Execute a synchronized HTTP/1.1 last-byte barrier or HTTP/2 single-packet "
          "multiplexed burst (2..20 simultaneous requests) inside frozen scope and "
          "store redacted timing/status/body evidence in EventStore.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "url": _STR,
           "method": {"type": "string", "enum": sorted(ALLOWED_METHODS), "default": "POST"},
           "protocol": {"type": "string", "enum": ["http11", "h2"], "default": "http11"},
           "headers": _OBJ,
           "session_id": _STR,
           "body": _STR,
           "json_body": {},
           "count": {"type": "integer", "minimum": 2, "maximum": 20, "default": 5},
           "timeout": {"type": "number", "default": 10.0},
           "max_bytes": {"type": "integer", "default": 65536},
           "request_variants": {"type": "array", "items": _OBJ},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "url"]),
    _tool("verify_workflow",
          "Execute a multi-step HTTP state-machine workflow (normal, skip_step, "
          "replay_step, reorder_steps, cross_actor_step) inside frozen scope with "
          "deterministic invariant assertions and EventStore evidence recording.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "steps": {"type": "array", "items": _OBJ},
           "invariants": {"type": "array", "items": _OBJ},
           "mode": {"type": "string",
                    "enum": ["normal", "skip_step", "replay_step",
                             "reorder_steps", "cross_actor_step"],
                    "default": "normal"},
           "target_step": _STR,
           "swap_with": _STR,
           "repeat_count": {"type": "integer", "minimum": 2, "maximum": 5, "default": 2},
           "alt_session_id": _STR,
           "session_id": _STR,
           "alt_identity_label": _STR,
           "alt_headers": _OBJ,
           "initial_vars": _OBJ,
           "timeout": {"type": "number", "default": 10.0},
           "max_bytes": {"type": "integer", "default": 65536},
           "include_lasr_headers": {**_BOOL, "default": True},
           "tls_impersonate": _STR,
           "proxy_url": _STR,
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "steps"]),
    _tool("diff_evidence",
          "Normalize dynamic noise (UUIDs, timestamps, tokens, volatile headers) "
          "and semantically compare two or more stored HTTP observations in a run "
          "(cross-actor parity, subset disclosure, soft-200 error/SPA fallback).",
          {"run_id": _STR,
           "baseline_ref": _STR,
           "candidate_ref": _STR,
           "baseline_label": _STR,
           "candidate_label": _STR,
           "refs": _OBJ},
          ["run_id"]),
    _tool("surface_diff",
          "Compare two surface snapshots or runs to prioritize newly introduced "
          "routes, parameters, GraphQL operations, JS chunks, and Server Actions.",
          {"baseline_run_id": _STR,
           "current_run_id": _STR,
           "baseline_snapshot": _OBJ,
           "current_snapshot": _OBJ},
          []),
    _tool("track_marker",
          "Issue unique benign markers (lasrmk_<hex>), scan observed responses or "
          "evidence refs for second-order / cross-actor propagation, or summarize hits.",
          {"run_id": _STR,
           "action": {"type": "string", "enum": ["issue", "scan", "summary"]},
           "source_endpoint": _STR,
           "field": _STR,
           "channel": _STR,
           "actor": _STR,
           "note": _STR,
           "sink_endpoint": _STR,
           "sink_channel": _STR,
           "sink_actor": _STR,
           "body_text": _STR,
           "evidence_ref": _STR},
          ["run_id", "action"]),
    _tool("import_session",
          "Persist named actor session profiles (mode 0600 outside EventStore) from "
          "Playwright storageState/headers/cookies and/or ingest HAR, Burp XML, or "
          "cURL traffic with automatic object-ID harvesting.",
          {"run_id": _STR,
           "session_id": _STR,
           "storage_state": {},
           "headers": _OBJ,
           "cookies": {"type": "array", "items": _OBJ},
           "refresh_spec": {
               "type": "object",
               "description": (
                   "Optional auto-refresh spec on HTTP 401: "
                   "{url, method?, headers?, body?, json_body?, extract_token_path?, header_name?, prefix?}"
               ),
           },
           "har": {},
           "burp_xml": _STR,
           "curl": _STR,
           "tls_impersonate": _STR,
           "user_agent": _STR,
           "proxy_url": _STR},
          ["run_id"]),
    _tool("replay_matrix",
          "Autorize-in-LASR: replay captured requests across named actor profiles, "
          "stripped anonymous context, and optional method overrides inside frozen "
          "scope, automatically filtering soft-200/SPA noise via differential_oracle.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "requests": {"type": "array", "items": _OBJ},
           "actors": _OBJ,
           "baseline_actor": _STR,
           "include_stripped_auth": {**_BOOL, "default": True},
           "method_overrides": {"type": "array", "items": _STR},
           "timeout": {"type": "number", "default": 10.0},
           "max_bytes": {"type": "integer", "default": 65536},
           "include_lasr_headers": {**_BOOL, "default": True},
           "tls_impersonate": _STR,
           "proxy_url": _STR,
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "requests", "actors"]),
    _tool("auth_audit",
          "Deterministic JWT, OAuth2/OIDC authorize URL, Set-Cookie, CSRF entropy/"
          "binding, and live in-scope CORS credential-reflection auditor.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR, "claim_token": _STR,
           "jwt": _STR,
           "oauth_url": _STR,
           "set_cookies": {"type": "array", "items": _STR},
           "csrf_a": _STR,
           "csrf_b": _STR,
           "cors_url": _STR,
           "headers": _OBJ,
           "test_origins": {"type": "array", "items": _STR}},
          []),
    _tool("audit_graphql",
          "Audit an in-scope GraphQL endpoint (introspection, field suggestions, "
          "array batching, aliases, GET queries) and record LASR-observed evidence.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "url": _STR,
           "headers": _OBJ,
           "session_id": _STR,
           "timeout": {"type": "number", "default": 10.0},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "url"]),
    _tool("audit_cache",
          "Audit shared-cache response headers and benign forwarding-header "
          "reflection/persistence inside frozen scope with LASR-observed evidence.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "url": _STR,
           "headers": _OBJ,
           "session_id": _STR,
           "timeout": {"type": "number", "default": 10.0},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "url"]),
    _tool("observe_websocket",
          "Perform a scope-checked RFC 6455 ws:// or wss:// handshake and bounded "
          "frame exchange with custom Origin/auth headers and EventStore evidence.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "url": _STR,
           "headers": _OBJ,
           "origin": _STR,
           "subprotocols": {"type": "array", "items": _STR},
           "send_messages": {"type": "array"},
           "max_receive": {"type": "integer", "minimum": 0, "maximum": 20, "default": 10},
           "timeout": {"type": "number", "default": 10.0},
           "identity_label": _STR,
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "url"]),
    _tool("oob_issue",
          "Mint a unique out-of-band (OOB) callback token and URL persisted in "
          "EventStore for blind SSRF/XXE/stored verification.",
          {"run_id": _STR, "label": _STR, "intent_id": _STR, "oob_base": _STR},
          ["run_id"]),
    _tool("oob_poll",
          "Correlate out-of-band interactions from supplied feed text, a stored "
          "evidence_ref, or an in-scope feed_url.",
          {"run_id": _STR, "feed_text": _STR, "evidence_ref": _STR,
           "feed_url": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "oob_base": _STR},
          ["run_id"]),
    _tool("observe_browser",
          "Execute a scope-checked LASR BrowserTool action on the shared per-run "
          "Camoufox context (goto, click, fill, select, press, wait_for, fetch "
          "[same-origin Firefox TLS + automatic cross-origin context fallback], "
          "run_flow, cookies, sync_session [action_args: {direction:'export'|'import', "
          "session_id, actor?, headers?}], set_identity, captcha [op:'detect'|'mint'], "
          "text, links, forms, eval, screenshot, network, new_tab, close_tab, "
          "list_tabs, xss_probe, xss_post_probe, xss_header_probe, "
          "xss_postmessage_probe) with EventStore evidence recording.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR, "action": _STR,
           "action_args": _OBJ,
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "action"]),
    _tool("export_poc",
          "Generate a triager-ready submission package: sanitized dual-actor curl, "
          "stdlib Python replay script, side-by-side differential summary, Triage "
          "Gate verdict, CVSS 3.1 check, and optional platform report format "
          "(generic|hackerone|bugcrowd|intigriti).",
          {"run_id": _STR, "finding_id": _STR, "cvss_vector": _STR,
           "include_python_poc": {**_BOOL, "default": True},
           "platform": {
               "type": "string",
               "enum": ["generic", "hackerone", "bugcrowd", "intigriti"],
               "default": "generic",
           }},
          ["run_id"]),
    _tool("analyze_js",
          "Static JS/HTML code-hygiene analyzer (dynamic fetch path templates, "
          "postMessage origin checks, unsafe DOM/merge sinks, client redirects, "
          "Next.js Server Actions, API/header inventory). Supports offline source "
          "or in-scope URL with optional bounded multi-chunk discovery (script "
          "sources + webpack runtime registry), referenced + orphaned source-map "
          "recovery, and logic-defined auth-sink tracing.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "source": _STR,
           "source_name": {"type": "string", "default": "inline.js"},
           "url": _STR,
           "headers": _OBJ,
           "session_id": _STR,
           "discover_chunks": {**_BOOL, "default": False},
           "max_chunks": {"type": "integer", "minimum": 1, "maximum": 15, "default": 8},
           "inspect_sourcemaps": {**_BOOL, "default": True},
           "probe_orphaned_sourcemaps": {**_BOOL, "default": True},
           "include_lasr_headers": {**_BOOL, "default": True},
           "tls_impersonate": _STR,
           "timeout": {"type": "number", "default": 10.0},
           "max_findings": {"type": "integer", "minimum": 1, "maximum": 250, "default": 100},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          []),
    _tool("run_probe_recipe",
          "Run a declarative multi-step HTTP QA recipe (1..20 steps) inside frozen "
          "scope via observe_http with variable extraction (json/header/regex/status), "
          "per-step assertions, cross-step differential comparisons, and EventStore "
          "evidence refs for every step.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "steps": {"type": "array", "items": _OBJ},
           "comparisons": {"type": "array", "items": _OBJ},
           "initial_vars": _OBJ,
           "timeout": {"type": "number", "default": 10.0},
           "max_bytes": {"type": "integer", "default": 65536},
           "proxy_url": _STR,
           "include_lasr_headers": {**_BOOL, "default": True},
           "tls_impersonate": _STR,
           "stop_on_assertion_failure": {**_BOOL, "default": False},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "steps"]),
    _tool("correlate_leads",
          "Offline deterministic correlator over a run's recorded leads, findings, "
          "and coverage signals, returning multi-signal risk compositions, "
          "unexplored leads, and prioritized follow-up audit intent recommendations.",
          {"run_id": _STR},
          ["run_id"]),
    _tool("audit_schema",
          "Parse an OpenAPI 3.x / Swagger 2.0 specification (offline JSON or in-scope URL), "
          "compute coverage gaps and undocumented shadow endpoints against run "
          "measured_coverage, and auto-generate ready-to-run probe_recipe batches.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "spec": {"description": "OpenAPI/Swagger JSON object or string"},
           "url": _STR,
           "headers": _OBJ,
           "base_url": _STR,
           "generate_recipes": {**_BOOL, "default": True},
           "execute_recipes": {**_BOOL, "default": False},
           "max_recipe_steps": {"type": "integer", "minimum": 1, "maximum": 20, "default": 20},
           "session_id": _STR,
           "include_lasr_headers": {**_BOOL, "default": True},
           "tls_impersonate": _STR,
           "timeout": {"type": "number", "default": 10.0},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          []),
    _tool("audit_compliance",
          "Run defensive web security-control compliance verification inside frozen scope: "
          "mode='csrf' (token omission, cross-actor swap, untrusted Origin, Content-Type "
          "downgrade) or mode='cspt' (SPA client-side path prefix resolution hygiene).",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "mode": {"type": "string", "enum": ["csrf", "cspt"], "default": "csrf"},
           "url": _STR,
           "method": {"type": "string", "default": "POST"},
           "headers": _OBJ,
           "json_body": {"description": "Optional JSON body for csrf mode"},
           "body": _STR,
           "csrf_header": _STR,
           "csrf_field": _STR,
           "actor_b_csrf_token": _STR,
           "untrusted_origin": {"type": "string", "default": "https://untrusted-audit.invalid"},
           "test_content_type_downgrade": {**_BOOL, "default": True},
           "session_id": _STR,
           "param_name": _STR,
           "expected_api_prefix": _STR,
           "control_records": {"type": "array", "items": _OBJ},
           "probe_records": {"type": "array", "items": _OBJ},
           "timeout": {"type": "number", "default": 10.0},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "url"]),
    _tool("audit_web_hygiene",
          "Run defensive HTTP configuration hygiene audits inside frozen scope: "
          "mode='headers' (CSP/framing/HSTS/nosniff/banners/diagnostics/metadata), "
          "mode='cache_isolation' (authenticated vs anonymous caching on static suffixes), "
          "mode='redirect_host' (RFC 2606 .invalid redirect allowlist & forwarding headers), "
          "or mode='upload_isolation' (served asset Content-Disposition/nosniff/origin).",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "mode": {
               "type": "string",
               "enum": ["headers", "cache_isolation", "redirect_host", "upload_isolation"],
               "default": "headers",
           },
           "url": _STR,
           "headers": _OBJ,
           "session_id": _STR,
           "check_metadata_paths": {**_BOOL, "default": False},
           "main_app_origin": _STR,
           "redirect_params": {"type": "array", "items": _STR},
           "audit_host": {"type": "string", "default": "untrusted-audit.invalid"},
           "check_forwarding_headers": {**_BOOL, "default": True},
           "suffixes": {"type": "array", "items": _STR},
           "timeout": {"type": "number", "default": 10.0},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "url"]),
    _tool("analyze_source",
          "Offline multi-language static security hygiene linter (Python + AST taint, "
          "JavaScript, TypeScript, Go, Java, PHP, Ruby, C#) over inline source text "
          "or a local file/directory, with optional git_diff filtering and SARIF 2.1.0 output.",
          {"source": _STR,
           "filename": {"type": "string", "default": "snippet.py"},
           "language": _STR,
           "path": _STR,
           "languages": {"type": "array", "items": _STR},
           "git_diff": {"type": "string", "description": "Optional git ref (e.g. HEAD, main..HEAD, working) to audit only changed lines"},
           "output_format": {"type": "string", "enum": ["json", "sarif"], "default": "json"},
           "max_files": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
           "max_file_bytes": {"type": "integer", "minimum": 1024, "maximum": 2097152, "default": 262144},
           "max_findings": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
           "run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "log"},
           "idempotency_key": _STR},
          []),
    _tool("exploit_payloads",
          "Offline active exploit payload generator (no target traffic): "
          "bug_class in sqli, nosqli, cmdi, xxe, ssti, deserialization, "
          "smuggling, ssrf. Returns payload packages for SQLi/NoSQLi dump, "
          "command injection, XXE file read, SSTI RCE, deserialization "
          "gadget chains, CL.TE/TE.CL request smuggling timing probes, and "
          "the SSRF scheme matrix (file/dict/gopher/encodings/OOB).",
          {"bug_class": {"type": "string",
                         "enum": ["sqli", "nosqli", "cmdi", "xxe", "ssti",
                                  "deserialization", "smuggling", "ssrf"]},
           "dbms": {"type": "string", "default": "mysql"},
           "columns": {"type": "integer", "minimum": 1, "maximum": 50, "default": 4},
           "union_query": _STR,
           "delay": {"type": "number", "default": 3.0},
           "command": _STR,
           "marker": _STR,
           "target_file": {"type": "string", "default": "/etc/passwd"},
           "oob_url": _STR,
           "engine": {"type": "string", "default": "auto"},
           "serializer": {"type": "string", "default": "python_pickle"},
           "gadget_chain": _STR,
           "technique": {"type": "string", "default": "both"},
           "host": {"type": "string", "default": "vulnerable-website.com"},
           "path": {"type": "string", "default": "/"}},
          ["bug_class"]),
    _tool("exploit_verify",
          "Active scope-checked exploit verification inside frozen run/intent "
          "scope. mode in sqli, nosqli, cmdi, xxe, ssti, deserialization, "
          "smuggling, ssrf. Sends generated payloads through LASR observation gates "
          "and reports deterministic confirmed signals (error/boolean/time, "
          "marker, file read, timing) plus stored evidence.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "mode": {"type": "string",
                    "enum": ["sqli", "nosqli", "cmdi", "xxe", "ssti",
                             "deserialization", "smuggling", "ssrf"]},
           "url": _STR,
           "parameter": _STR,
           "inject_in": {"type": "string",
                         "enum": ["query", "form", "json", "body", "body_base64"]},
           "method": _STR,
           "headers": _OBJ,
           "body": _STR,
           "json_body": {"description": "Optional base JSON body"},
           "body_template": _STR,
           "content_type": _STR,
           "dbms": {"type": "string", "default": "mysql"},
           "columns": {"type": "integer", "minimum": 1, "maximum": 50, "default": 4},
           "union_query": _STR,
           "delay": {"type": "number", "default": 2.5},
           "command": _STR,
           "target_file": {"type": "string", "default": "/etc/passwd"},
           "expect_regex": _STR,
           "oob_url": _STR,
           "engine": {"type": "string", "default": "auto"},
           "serializer": {"type": "string", "default": "auto"},
           "gadget_chain": _STR,
           "technique": {"type": "string", "default": "both"},
           "success_marker": _STR,
           "allow_raw_protocols": {**_BOOL, "default": False},
           "oob_hits": {"type": "array", "items": _STR,
                        "description": "Observed collaborator hit URLs/paths; ssrf/xxe OOB confirmation requires a hit carrying this run's marker"},
           "max_payloads": {"type": "integer", "minimum": 1, "maximum": 16, "default": 16},
           "session_id": _STR,
           "timeout": {"type": "number", "default": 10.0},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "mode", "url"]),
    _tool("poll_mailbox",
          "Strictly read-only IMAP/vault mailbox poll (INBOX + Spam by default) "
          "to extract verification OTP codes, in-scope activation links, or test "
          "plus-address aliases without exposing mailbox passwords.",
          {"mailbox": _STR,
           "mode": {"type": "string", "enum": ["verify", "alias", "test"], "default": "verify"},
           "tag": {"type": "string", "default": "test"},
           "to_address": _STR,
           "sender": _STR,
           "subject_contains": _STR,
           "since_seconds": {"type": "number", "default": 900.0},
           "wait_seconds": {"type": "number", "minimum": 0.0, "maximum": 60.0, "default": 0.0},
           "folders": {"type": "array", "items": _STR},
           "include_spam": {**_BOOL, "default": True},
           "max_messages": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
           "vault_path": _STR,
           "run_id": _STR},
          ["mailbox"]),
    _tool("sitemap",
          "Unified offline EventStore SiteMap / endpoint inventory aggregating "
          "all discovered and observed endpoints across observe_http, browser "
          "network/fetch, analyze_js, audit_schema, and coverage_delta.",
          {"run_id": _STR,
           "host": _STR,
           "method": _STR,
           "untested_only": {**_BOOL, "default": False},
           "limit": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 500}},
          ["run_id"]),
    _tool("search_evidence",
          "Full-text or regex search across all stored EventStore observations and "
          "evidence blobs for a run (returns redacted, nonce-framed snippets and "
          "evidence_refs without calling get_evidence one blob at a time).",
          {"run_id": _STR,
           "query": _STR,
           "regex": {**_BOOL, "default": False},
           "host": _STR,
           "method": _STR,
           "status": {"type": "integer"},
           "tool": _STR,
           "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
           "snippet_chars": {"type": "integer", "minimum": 60, "maximum": 800, "default": 240}},
          ["run_id", "query"]),
    _tool("export_har",
          "Export a sanitized HAR 1.2 archive (sensitive headers and query secrets "
          "redacted) from stored HTTP & browser observations in a run.",
          {"run_id": _STR,
           "host": _STR,
           "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200}},
          ["run_id"]),
    _tool("add_intents_batch",
          "Coordinator batch intent creation: atomically validate and create up to "
          "25 task packets, or set from_sitemap_untested=True / "
          "from_correlate_leads=True with run_id to auto-seed follow-up intents "
          "(automatically skipping TTDA-quarantined hosts).",
          {"packets": {"type": "array", "items": _OBJ},
           "run_id": _STR,
           "from_sitemap_untested": {**_BOOL, "default": False},
           "from_correlate_leads": {**_BOOL, "default": False},
           "max_intents": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10},
           "budget": _OBJ,
           "lease_seconds": {"type": "integer", "minimum": 30, "maximum": 86400, "default": 180},
           "coordinator_token": _STR},
          []),
    _tool("match_components",
          "Fingerprint software components/versions from a run's EventStore "
          "observations and/or local manifests (package.json, requirements.txt, "
          "go.mod, composer.json, Cargo.toml) and match against offline curated "
          "CVEs, local GHSA/KEV/EPSS files, and optional live OSV.dev batch API.",
          {"run_id": _STR,
           "manifest_paths": {"type": "array", "items": _STR},
           "components": {"type": "array", "items": _OBJ},
           "ghsa_path": _STR,
           "kev_path": _STR,
           "epss_path": _STR,
           "allow_online": {**_BOOL, "default": False},
           "timeout": {"type": "number", "default": 10.0}},
          []),
    _tool("lessons",
          "Cross-hunt persistent lessons store (mode 0600, auto-redacted): "
          "recall prior verified takeaways & pitfalls for a target/stack, "
          "record a new lesson, or list stored lessons.",
          {"action": {"type": "string", "enum": ["recall", "record", "list"], "default": "recall"},
           "query": _STR,
           "title": _STR,
           "lesson": _STR,
           "tags": {"type": "array", "items": _STR},
           "stack": {"type": "array", "items": _STR},
           "bug_class": _STR,
           "outcome": {"type": "string", "enum": ["confirmed", "pitfall", "technique", "negative"], "default": "confirmed"},
           "target_hint": _STR,
           "run_id": _STR,
           "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 6}},
          []),
    _tool("verify_write_restore",
          "Safe cross-actor write-IDOR verifier: snapshots owner's benign field "
          "(GET read_url), attempts mutation as attacker (write_url), verifies "
          "persistence on owner GET, and always restores the original value in "
          "a finally block with full EventStore evidence.",
          {"run_id": _STR, "intent_id": _STR, "worker_id": _STR,
           "claim_token": _STR,
           "read_url": _STR,
           "write_url": _STR,
           "field_path": _STR,
           "owner_session_id": _STR,
           "attacker_session_id": _STR,
           "owner_headers": _OBJ,
           "attacker_headers": _OBJ,
           "write_method": {"type": "string", "enum": ["POST", "PUT", "PATCH"], "default": "PATCH"},
           "restore_method": {"type": "string", "enum": ["POST", "PUT", "PATCH"]},
           "body_template": {},
           "probe_value": _STR,
           "include_lasr_headers": {**_BOOL, "default": True},
           "tls_impersonate": _STR,
           "proxy_url": _STR,
           "timeout": {"type": "number", "default": 10.0},
           "max_bytes": {"type": "integer", "default": 65536},
           "kind": {"type": "string", "enum": list(EVIDENCE_KINDS), "default": "response"},
           "idempotency_key": _STR},
          ["run_id", "intent_id", "worker_id", "read_url", "write_url", "field_path"]),
]


COORDINATOR_TOOLS = frozenset({
    "create_run", "add_intent", "add_intents_batch",
    "reopen", "record_finding", "create_campaign",
})

_CORE_TOOLSET = frozenset({
    "create_run", "add_intent", "claim", "release_claim",
    "heartbeat", "record_evidence", "observe_http", "submit_result",
    "complete_intent", "reopen", "record_finding", "status",
    "coverage",
})
_WORKER_BASE = frozenset({
    "claim", "release_claim", "heartbeat", "record_evidence",
    "observe_http", "submit_result", "complete_intent",
    "status", "coverage", "get_evidence", "sitemap", "search_evidence",
})
_RECON_TOOLSET = _WORKER_BASE | frozenset({
    "surface_diff", "analyze_js", "audit_schema", "audit_web_hygiene",
    "research_knowledge", "correlate_leads", "match_components", "lessons",
})
_AUTHZ_TOOLSET = _WORKER_BASE | frozenset({
    "import_session", "poll_mailbox", "replay_matrix", "diff_evidence",
    "race_check", "verify_workflow", "run_probe_recipe", "auth_audit",
    "audit_compliance", "audit_graphql", "track_marker",
    "verify_write_restore", "lessons",
})
_BROWSER_TOOLSET = _WORKER_BASE | frozenset({
    "import_session", "poll_mailbox", "observe_browser",
    "analyze_js", "audit_compliance", "track_marker", "lessons",
})
_WEB_TOOLSET = _CORE_TOOLSET | frozenset({
    "import_session", "replay_matrix", "diff_evidence", "race_check",
    "verify_workflow", "auth_audit", "audit_graphql", "audit_cache",
    "surface_diff", "track_marker", "get_evidence", "export_poc",
    "analyze_js", "run_probe_recipe", "correlate_leads",
    "audit_schema", "audit_compliance",
    "audit_web_hygiene", "analyze_source", "exploit_payloads",
    "exploit_verify", "poll_mailbox", "sitemap",
    "search_evidence", "export_har", "match_components",
    "lessons", "verify_write_restore",
})
_FULL_TOOLSET = frozenset(tool["name"] for tool in TOOLS)
TOOLSET_PROFILES: dict[str, frozenset[str]] = {
    "core": _CORE_TOOLSET,
    "recon": _RECON_TOOLSET,
    "authz": _AUTHZ_TOOLSET,
    "browser": _BROWSER_TOOLSET,
    "web": _WEB_TOOLSET,
    "full": _FULL_TOOLSET,
}


class HarnessMCPServer:
    def __init__(self, adapter: HarnessAdapter, *,
                 coordinator_token: str | None = None,
                 allowed_scopes: list[str] | None = None,
                 instructions: str | None = None,
                 bound_run: str | None = None,
                 bound_intent: str | None = None,
                 bound_worker: str | None = None,
                 local_coordinator: bool = False,
                 toolset: str = "full"):
        profile_name = str(toolset or "full").strip().lower()
        if profile_name not in TOOLSET_PROFILES:
            raise HarnessError(
                f"unknown toolset {toolset!r}; expected one of "
                + ", ".join(sorted(TOOLSET_PROFILES)))
        self.adapter = adapter
        self.coordinator_token = coordinator_token
        self.allowed_scopes = allowed_scopes
        self.instructions = instructions or INSTRUCTIONS
        # Optional per-process binding for worker sessions: every tool call
        # must stay inside the bound run/intent/worker.
        self.bound_run = bound_run or None
        self.bound_intent = bound_intent or None
        self.bound_worker = bound_worker or None
        # Opt-in flag for trusted local single-operator stdio sessions (e.g.
        # OpenCode / Claude Code) that coordinate multiple runs without
        # passing coordinator_token through chat transcripts. Never applies
        # when bound_worker or bound_intent is set.
        self.local_coordinator = bool(local_coordinator)
        # Process-local RAM cache of claim_tokens minted by claim() on THIS
        # MCP server instance, keyed by (run_id, intent_id, worker_id).
        # Prevents lost leases across host JS/codemode execution boundaries
        # while never exposing tokens in projections or SQLite.
        self._session_claim_tokens: dict[tuple[str, str, str], str] = {}
        self.toolset = profile_name
        self._active_tool_names = TOOLSET_PROFILES[profile_name]
        self._active_tools = [
            tool for tool in TOOLS if tool["name"] in self._active_tool_names
        ]

    def _binding_error(self, name: str,
                        arguments: dict[str, Any]) -> str | None:
        if not (self.bound_run or self.bound_intent or self.bound_worker):
            return None
        if name == "list_runs":
            if self.bound_run:
                return None
            return "list_runs is disabled on bound worker sessions without bound_run"
        if name == "research_knowledge":
            return None
        if name == "lessons" and not arguments.get("run_id"):
            return None
        if name in {"create_campaign", "campaign_status"}:
            return f"{name} is disabled on bound worker sessions"
        if name == "surface_diff" and self.bound_run:
            cur_r = arguments.get("current_run_id")
            if cur_r and str(cur_r) != self.bound_run:
                return f"this server is bound to run {self.bound_run!r}"
            return None
        if name == "auth_audit" and not arguments.get("cors_url") and not arguments.get("run_id"):
            return None
        if name == "analyze_js" and not arguments.get("url") and not arguments.get("run_id"):
            return None
        if name == "audit_schema" and not arguments.get("url") and not arguments.get("run_id"):
            return None
        if name == "analyze_source" and not arguments.get("run_id"):
            return None
        if name == "poll_mailbox" and not arguments.get("run_id"):
            return None
        if name == "match_components" and not arguments.get("run_id"):
            return None
        if name == "exploit_payloads":
            return None
        run_id = arguments.get("run_id")
        intent_id = arguments.get("intent_id")
        worker_id = arguments.get("worker_id")
        if name == "add_intents_batch" and isinstance(arguments.get("packets"), list):
            for pkt in arguments["packets"]:
                if isinstance(pkt, dict) and self.bound_run and str(pkt.get("run_id") or "") != self.bound_run:
                    return f"this server is bound to run {self.bound_run!r}"
            if self.bound_intent:
                return f"add_intents_batch is disabled when bound to single intent {self.bound_intent!r}"
            if arguments["packets"]:
                run_id = arguments["packets"][0].get("run_id", run_id)
        if name in {"add_intent", "submit_result", "complete_intent"}:
            packet = arguments.get("packet")
            if isinstance(packet, dict):
                run_id = packet.get("run_id", run_id)
                intent_id = packet.get("intent_id", intent_id)
        if self.bound_run and str(run_id or "") != self.bound_run:
            return f"this server is bound to run {self.bound_run!r}"
        intent_tools = {
            "add_intent", "claim", "release_claim", "heartbeat",
            "record_evidence", "observe_http", "race_check",
            "verify_workflow", "replay_matrix", "audit_graphql",
            "audit_cache", "observe_websocket",
            "observe_browser", "run_probe_recipe", "audit_compliance",
            "audit_web_hygiene", "exploit_verify", "verify_write_restore",
            "submit_result", "complete_intent", "reopen", "record_finding"}
        worker_tools = {
            "claim", "release_claim", "heartbeat", "record_evidence",
            "observe_http", "race_check", "verify_workflow",
            "replay_matrix", "audit_graphql", "audit_cache",
            "observe_websocket", "observe_browser", "run_probe_recipe",
            "audit_compliance", "audit_web_hygiene", "exploit_verify",
            "verify_write_restore", "submit_result", "complete_intent"}
        if name in {"analyze_js", "audit_schema"} and arguments.get("url"):
            intent_tools = intent_tools | {name}
            worker_tools = worker_tools | {name}
        if name == "analyze_source" and arguments.get("run_id"):
            intent_tools = intent_tools | {name}
            worker_tools = worker_tools | {name}
        if self.bound_intent and name in intent_tools \
                and str(intent_id or "") != self.bound_intent:
            return f"this server is bound to intent {self.bound_intent!r}"
        if self.bound_worker and name in worker_tools \
                and str(worker_id or "") != self.bound_worker:
            return f"this server is bound to worker {self.bound_worker!r}"
        return None

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(message, dict):
            return self._error(None, -32600, "invalid request")
        method = message.get("method")
        request_id = message.get("id")
        params = message.get("params") or {}
        if not isinstance(params, dict):
            return self._error(request_id, -32602, "params must be an object")
        if method == "notifications/initialized":
            return None
        if method == "initialize":
            requested = params.get("protocolVersion")
            version = (requested if isinstance(requested, str)
                       and requested.strip() else PROTOCOL_VERSION)
            return self._result(request_id, {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
                "instructions": self.instructions,
            })
        if method == "ping":
            return self._result(request_id, {})
        if method == "tools/list":
            return self._result(request_id, {"tools": self._active_tools})
        if method == "resources/list":
            return self._result(request_id, {"resources": []})
        if method == "resources/templates/list":
            return self._result(request_id, {"resourceTemplates": []})
        if method == "prompts/list":
            return self._result(request_id, {"prompts": []})
        if method == "logging/setLevel":
            return self._result(request_id, {})
        if method == "tools/call":
            return self._call_tool(request_id, params)
        if request_id is None:
            return None
        return self._error(request_id, -32601,
                           f"method not found: {method}")

    @staticmethod
    def _result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    @staticmethod
    def _error(request_id: Any, code: int,
               message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id,
                "error": {"code": code, "message": message}}

    @staticmethod
    def _claim_cache_key(name: str,
                         arguments: dict[str, Any]) -> tuple[str, str, str] | None:
        run_id = arguments.get("run_id")
        intent_id = arguments.get("intent_id")
        worker_id = arguments.get("worker_id")
        if name in {"submit_result", "complete_intent"}:
            packet = arguments.get("packet")
            if isinstance(packet, dict):
                run_id = packet.get("run_id", run_id)
                intent_id = packet.get("intent_id", intent_id)
        if run_id and intent_id and worker_id:
            return (str(run_id), str(intent_id), str(worker_id))
        return None

    def _call_tool(self, request_id: Any,
                   params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return self._error(request_id, -32602,
                               "tools/call needs name and arguments object")
        if name not in _FULL_TOOLSET:
            return self._tool_error(
                request_id, "validation", f"unknown tool: {name}")
        if name not in self._active_tool_names:
            return self._tool_error(
                request_id, "validation",
                f"tool {name!r} is not enabled in toolset {self.toolset!r}")
        try:
            if name in COORDINATOR_TOOLS and self.coordinator_token is not None:
                presented = str(arguments.get("coordinator_token") or "")
                if (not presented
                        and (self.bound_run or self.local_coordinator)
                        and not self.bound_worker and not self.bound_intent):
                    # Run-scoped or explicitly enabled local coordinator
                    # session (never a worker/intent-bound session): fill the
                    # token server-side from <db>.coordinator_token so the
                    # secret never transits the agent transcript.
                    presented = self.coordinator_token
                if not hmac.compare_digest(presented, self.coordinator_token):
                    return self._tool_error(
                        request_id, "coordinator_auth",
                        "coordinator_token is required for coordinator tools")
            if name == "create_run" and self.allowed_scopes:
                scope = arguments.get("scope")
                if not isinstance(scope, list) or any(
                        not isinstance(entry, str)
                        or not scope_entry_allowed(entry, self.allowed_scopes)
                        for entry in scope):
                    return self._tool_error(
                        request_id, "scope",
                        "run scope must stay within operator-allowed scopes")
            binding_error = self._binding_error(name, arguments)
            if binding_error is not None:
                return self._tool_error(request_id, "scope", binding_error)
            dispatch_args = arguments
            if name != "claim":
                raw_ct = arguments.get("claim_token")
                if raw_ct is None or str(raw_ct).strip().lower() in ("", "auto"):
                    ck = self._claim_cache_key(name, arguments)
                    cached_ct = self._session_claim_tokens.get(ck) if ck else None
                    if cached_ct:
                        dispatch_args = {**arguments, "claim_token": cached_ct}
            result = self._dispatch(name, dispatch_args)
            if name == "claim" and isinstance(result, dict):
                minted = result.get("claim_token")
                if minted and result.get("run_id") and result.get("intent_id") and result.get("worker_id"):
                    self._session_claim_tokens[(
                        str(result["run_id"]),
                        str(result["intent_id"]),
                        str(result["worker_id"]),
                    )] = str(minted)
            elif name == "create_run" and isinstance(result, dict):
                ac = result.get("auto_claimed")
                if (isinstance(ac, dict) and ac.get("claim_token")
                        and result.get("run_id") and ac.get("intent_id")
                        and ac.get("worker_id")):
                    self._session_claim_tokens[(
                        str(result["run_id"]),
                        str(ac["intent_id"]),
                        str(ac["worker_id"]),
                    )] = str(ac["claim_token"])
            elif name in {"submit_result", "complete_intent", "release_claim"}:
                ck = self._claim_cache_key(name, dispatch_args)
                if ck:
                    self._session_claim_tokens.pop(ck, None)
            elif name == "reopen":
                r_id = str(dispatch_args.get("run_id") or "")
                i_id = str(dispatch_args.get("intent_id") or "")
                if r_id and i_id:
                    for key in [k for k in self._session_claim_tokens
                                if k[0] == r_id and k[1] == i_id]:
                        self._session_claim_tokens.pop(key, None)
        except KeyError as exc:
            return self._tool_error(request_id, "validation",
                                    f"missing argument: {exc.args[0]}")
        except KillSwitchActive as exc:
            return self._tool_error(request_id, "kill_switch_active", str(exc))
        except LeaseConflict as exc:
            return self._tool_error(request_id, "lease_lost", str(exc))
        except HarnessScopeError as exc:
            return self._tool_error(
                request_id, "scope", str(exc),
                details=getattr(exc, "details", None))
        except (HarnessConflict, IdempotencyConflict) as exc:
            return self._tool_error(
                request_id, "conflict", str(exc),
                details=getattr(exc, "details", None))
        except (HarnessError, ValueError, TypeError, OverflowError) as exc:
            return self._tool_error(
                request_id, "validation", str(exc),
                details=getattr(exc, "details", None))
        except Exception as exc:
            return self._tool_error(request_id, "internal",
                                    f"{type(exc).__name__}: {exc}"[:400])
        payload = {"ok": True, **result}
        text = json.dumps(payload, sort_keys=True, allow_nan=False)
        if payload.get("_untrusted"):
            # Frame target-derived text for the host model with a fresh nonce.
            text, _nonce = frame_untrusted(text, tool=f"harness_{name}")
        return self._result(request_id, {
            "content": [{"type": "text", "text": text}],
            "structuredContent": payload,
            "isError": False,
        })

    def _tool_error(self, request_id: Any, error: str,
                    message: str, *,
                    details: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False, "error": error, "message": message}
        if details:
            payload["details"] = details
            if "remaining_budget" in details:
                payload["remaining_budget"] = details["remaining_budget"]
        return self._result(request_id, {
            "content": [{"type": "text",
                         "text": json.dumps(payload, sort_keys=True, allow_nan=False)}],
            "structuredContent": payload,
            "isError": True,
        })

    def _dispatch(self, name: str,
                  args: dict[str, Any]) -> dict[str, Any]:
        adapter = self.adapter
        if name == "create_run":
            return adapter.create_run(
                run_id=args["run_id"], target=args["target"],
                scope=args["scope"], budget=args.get("budget"),
                auth_hosts=args.get("auth_hosts"),
                auto_claim_worker=args.get("auto_claim_worker"),
                auto_intent_id=args.get("auto_intent_id"),
                auto_objective=args.get("auto_objective"),
                auto_budget=args.get("auto_budget"),
                auto_lease_seconds=(
                    int(args["auto_lease_seconds"])
                    if args.get("auto_lease_seconds") is not None else 300
                ))
        if name == "add_intent":
            return adapter.add_intent(args["packet"])
        if name == "claim":
            return adapter.claim(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                idempotency_key=args["idempotency_key"],
                lease_seconds=args.get("lease_seconds"),
                claim_token=args.get("claim_token"))
        if name == "heartbeat":
            return adapter.heartbeat(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                idempotency_key=args["idempotency_key"],
                usage=args.get("usage"),
                usage_delta=args.get("usage_delta"),
                usage_scope=str(args.get("usage_scope") or "attempt"),
                coverage_delta=args.get("coverage_delta"),
                lease_seconds=args.get("lease_seconds"))
        if name == "record_evidence":
            if args.get("content_base64") is not None:
                try:
                    content = base64.b64decode(
                        str(args["content_base64"]), validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise HarnessError(
                        "content_base64 is not valid base64") from exc
            elif args.get("content_text") is not None:
                content = str(args["content_text"]).encode()
            else:
                raise HarnessError(
                    "record_evidence needs content_base64 or content_text")
            return adapter.record_evidence(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"], content=content,
                kind=args["kind"],
                media_type=args.get("media_type")
                or "application/octet-stream",
                idempotency_key=args["idempotency_key"])
        if name == "observe_http":
            return adapter.observe_http(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"], url=args["url"],
                idempotency_key=args.get("idempotency_key"),
                method=args.get("method") or "GET",
                kind=args.get("kind") or "response",
                headers=args.get("headers"),
                body=args.get("body"),
                json_body=args.get("json_body"),
                body_base64=args.get("body_base64"),
                multipart=args.get("multipart"),
                session_id=args.get("session_id"),
                clear_session=bool(args.get("clear_session", False)),
                identity_label=args.get("identity_label"),
                follow_redirects=bool(args.get("follow_redirects", True)),
                include_lasr_headers=bool(
                    args.get("include_lasr_headers", True)),
                retries=args.get("retries"),
                proxy_url=args.get("proxy_url"),
                tls_impersonate=args.get("tls_impersonate"),
                chunked_body=bool(args.get("chunked_body", False)),
                timeout=args.get("timeout") or 10.0,
                max_bytes=args.get("max_bytes") or 65536)
        if name == "submit_result":
            return adapter.submit_result(
                args["packet"], worker_id=args["worker_id"],
                claim_token=args["claim_token"])
        if name == "release_claim":
            return adapter.release_claim(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                reason=args.get("reason") or "",
                idempotency_key=args.get("idempotency_key"))
        if name == "complete_intent":
            return adapter.complete_intent(
                packet=args["packet"], worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                evidence_items=args.get("evidence_items"))
        if name == "reopen":
            return adapter.reopen(
                run_id=args["run_id"], intent_id=args["intent_id"],
                reason=args["reason"],
                idempotency_key=args["idempotency_key"],
                coordinator=args.get("coordinator") or "coordinator",
                force=bool(args.get("force", False)))
        if name == "record_finding":
            return adapter.record_finding(
                run_id=args["run_id"], intent_id=args["intent_id"],
                finding=args["finding"],
                idempotency_key=args["idempotency_key"])
        if name == "status":
            return adapter.status(args["run_id"])
        if name == "coverage":
            return adapter.coverage(args["run_id"])
        if name == "list_runs":
            res = adapter.list_runs()
            if self.bound_run:
                filtered = [
                    r for r in res["runs"] if r["run_id"] == self.bound_run]
                return {**res, "runs": filtered, "count": len(filtered)}
            return res
        if name == "get_evidence":
            return adapter.get_evidence(
                run_id=args["run_id"],
                evidence_ref=args["evidence_ref"],
                offset=args["offset"] if args.get("offset") is not None else 0,
                max_bytes=(args["max_bytes"]
                           if args.get("max_bytes") is not None else 16384),
                unwrap_body=(args["unwrap_body"]
                             if "unwrap_body" in args else True),
                step_index=args.get("step_index"),
                step_name=args.get("step_name"))
        if name == "export_report":
            return adapter.export_report(
                run_id=args["run_id"],
                format=args.get("format") or "markdown")
        if name == "export_bundle":
            return adapter.export_bundle(run_id=args["run_id"])
        if name == "create_campaign":
            from .campaign import CampaignManager
            mgr = CampaignManager(adapter.store)
            if self.allowed_scopes:
                for t in args["targets"]:
                    entries = (
                        list(t.get("scope") or [t.get("host", "")])
                        if isinstance(t, dict) else [str(t)]
                    )
                    if any(
                        not isinstance(e, str)
                        or not scope_entry_allowed(e, self.allowed_scopes)
                        for e in entries
                    ):
                        raise HarnessScopeError(
                            "campaign targets must stay within operator-allowed scopes")
            return mgr.create_campaign(
                campaign_id=args["campaign_id"],
                targets=args["targets"],
                templates=args.get("templates"),
                budget_per_intent=args.get("budget_per_intent"),
                group_size=int(args.get("group_size") or 4),
                one_run_per_host=bool(args.get("one_run_per_host", False)),
                lease_seconds=args.get("lease_seconds"),
            )
        if name == "campaign_status":
            from .campaign import CampaignManager
            return CampaignManager(adapter.store).campaign_status(
                args["campaign_id"])
        if name == "research_knowledge":
            from .research_scraper import research_knowledge
            return research_knowledge(
                args["query"],
                allow_online=bool(args.get("allow_online", False)),
                force_online=bool(args.get("force_online", False)),
                urls=args.get("urls"),
                save_scraped=bool(args.get("save_scraped", False)),
                pack=str(args.get("pack") or ""),
                domain=str(args.get("domain") or ""),
                limit=int(args.get("limit") or 8),
            )
        if name == "race_check":
            return adapter.race_check(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"], claim_token=args["claim_token"],
                url=args["url"],
                method=args.get("method") or "POST",
                protocol=args.get("protocol") or "http11",
                headers=args.get("headers"),
                session_id=args.get("session_id"),
                body=args.get("body"),
                json_body=args.get("json_body"),
                count=int(args.get("count") or 5),
                timeout=float(args.get("timeout") or 10.0),
                max_bytes=int(args.get("max_bytes") or 65536),
                request_variants=args.get("request_variants"),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "verify_workflow":
            return adapter.verify_workflow(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"], claim_token=args["claim_token"],
                steps=args["steps"],
                invariants=args.get("invariants"),
                mode=args.get("mode") or "normal",
                target_step=args.get("target_step"),
                swap_with=args.get("swap_with"),
                repeat_count=int(args.get("repeat_count") or 2),
                alt_session_id=args.get("alt_session_id"),
                default_session_id=args.get("session_id"),
                alt_identity_label=args.get("alt_identity_label"),
                alt_headers=args.get("alt_headers"),
                initial_vars=args.get("initial_vars"),
                timeout=float(args.get("timeout") or 10.0),
                max_bytes=int(args.get("max_bytes") or 65536),
                include_lasr_headers=bool(
                    args.get("include_lasr_headers", True)),
                tls_impersonate=args.get("tls_impersonate"),
                proxy_url=args.get("proxy_url"),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "diff_evidence":
            return adapter.diff_evidence(
                run_id=args["run_id"],
                baseline_ref=args.get("baseline_ref"),
                candidate_ref=args.get("candidate_ref"),
                baseline_label=args.get("baseline_label") or "baseline",
                candidate_label=args.get("candidate_label") or "candidate",
                refs=args.get("refs"),
            )
        if name == "surface_diff":
            return adapter.surface_diff(
                baseline_run_id=args.get("baseline_run_id"),
                current_run_id=args.get("current_run_id"),
                baseline_snapshot=args.get("baseline_snapshot"),
                current_snapshot=args.get("current_snapshot"),
            )
        if name == "track_marker":
            return adapter.track_marker(
                run_id=args["run_id"],
                action=args["action"],
                source_endpoint=str(args.get("source_endpoint") or ""),
                field=str(args.get("field") or ""),
                channel=str(args.get("channel") or "http_body"),
                actor=str(args.get("actor") or "user_a"),
                note=str(args.get("note") or ""),
                sink_endpoint=str(args.get("sink_endpoint") or ""),
                sink_channel=str(args.get("sink_channel") or "http_response"),
                sink_actor=str(args.get("sink_actor") or "user_a"),
                body_text=args.get("body_text"),
                evidence_ref=args.get("evidence_ref"),
            )
        if name == "import_session":
            return adapter.import_session(
                run_id=args["run_id"],
                session_id=args.get("session_id"),
                storage_state=args.get("storage_state"),
                headers=args.get("headers"),
                cookies=args.get("cookies"),
                refresh_spec=args.get("refresh_spec"),
                har=args.get("har"),
                burp_xml=args.get("burp_xml"),
                curl=args.get("curl"),
                tls_impersonate=args.get("tls_impersonate"),
                user_agent=args.get("user_agent"),
                proxy_url=args.get("proxy_url"),
            )
        if name == "replay_matrix":
            return adapter.replay_matrix(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"], claim_token=args["claim_token"],
                requests=args["requests"], actors=args["actors"],
                baseline_actor=args.get("baseline_actor"),
                include_stripped_auth=bool(args.get("include_stripped_auth", True)),
                method_overrides=args.get("method_overrides"),
                timeout=float(args.get("timeout") or 10.0),
                max_bytes=int(args.get("max_bytes") or 65536),
                include_lasr_headers=bool(
                    args.get("include_lasr_headers", True)),
                tls_impersonate=args.get("tls_impersonate"),
                proxy_url=args.get("proxy_url"),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "auth_audit":
            return adapter.auth_audit(
                run_id=args.get("run_id"),
                intent_id=args.get("intent_id"),
                worker_id=args.get("worker_id"),
                claim_token=args.get("claim_token"),
                jwt=args.get("jwt"),
                oauth_url=args.get("oauth_url"),
                set_cookies=args.get("set_cookies"),
                csrf_a=args.get("csrf_a"),
                csrf_b=args.get("csrf_b"),
                cors_url=args.get("cors_url"),
                headers=args.get("headers"),
                test_origins=args.get("test_origins"),
            )
        if name == "audit_graphql":
            return adapter.audit_graphql(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"], claim_token=args["claim_token"],
                url=args["url"],
                headers=args.get("headers"),
                session_id=args.get("session_id"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "audit_cache":
            return adapter.audit_cache(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"], claim_token=args["claim_token"],
                url=args["url"],
                headers=args.get("headers"),
                session_id=args.get("session_id"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "observe_websocket":
            return adapter.observe_websocket(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"], claim_token=args["claim_token"],
                url=args["url"],
                headers=args.get("headers"),
                origin=args.get("origin"),
                subprotocols=args.get("subprotocols"),
                send_messages=args.get("send_messages"),
                max_receive=int(args["max_receive"]) if args.get("max_receive") is not None else 10,
                timeout=float(args.get("timeout") or 10.0),
                identity_label=args.get("identity_label"),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "oob_issue":
            return adapter.oob_issue(
                run_id=args["run_id"],
                label=str(args.get("label") or ""),
                intent_id=args.get("intent_id"),
                oob_base=args.get("oob_base"),
            )
        if name == "oob_poll":
            return adapter.oob_poll(
                run_id=args["run_id"],
                feed_text=args.get("feed_text"),
                evidence_ref=args.get("evidence_ref"),
                feed_url=args.get("feed_url"),
                intent_id=args.get("intent_id"),
                worker_id=args.get("worker_id"),
                claim_token=args.get("claim_token"),
                oob_base=args.get("oob_base"),
            )
        if name == "observe_browser":
            return adapter.observe_browser(
                run_id=args["run_id"], intent_id=args["intent_id"],
                worker_id=args["worker_id"], claim_token=args["claim_token"],
                action=args["action"],
                action_args=args.get("action_args"),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "export_poc":
            return adapter.export_poc(
                run_id=args["run_id"],
                finding_id=args.get("finding_id"),
                cvss_vector=args.get("cvss_vector"),
                include_python_poc=bool(args.get("include_python_poc", True)),
                platform=str(args.get("platform") or "generic"),
            )
        if name == "analyze_js":
            return adapter.analyze_js(
                run_id=args.get("run_id"),
                intent_id=args.get("intent_id"),
                worker_id=args.get("worker_id"),
                claim_token=args.get("claim_token"),
                source=args.get("source"),
                source_name=str(args.get("source_name") or "inline.js"),
                url=args.get("url"),
                headers=args.get("headers"),
                session_id=args.get("session_id"),
                discover_chunks=bool(args.get("discover_chunks", False)),
                max_chunks=(
                    int(args["max_chunks"])
                    if args.get("max_chunks") is not None else 8
                ),
                inspect_sourcemaps=bool(args.get("inspect_sourcemaps", True)),
                probe_orphaned_sourcemaps=bool(
                    args.get("probe_orphaned_sourcemaps", True)),
                include_lasr_headers=bool(
                    args.get("include_lasr_headers", True)),
                tls_impersonate=args.get("tls_impersonate"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                max_findings=(
                    int(args["max_findings"])
                    if args.get("max_findings") is not None else 100
                ),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "run_probe_recipe":
            return adapter.run_probe_recipe(
                run_id=args["run_id"],
                intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                steps=args["steps"],
                comparisons=args.get("comparisons"),
                initial_vars=args.get("initial_vars"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                max_bytes=int(args.get("max_bytes") or 65536),
                proxy_url=args.get("proxy_url"),
                include_lasr_headers=bool(
                    args.get("include_lasr_headers", True)),
                tls_impersonate=args.get("tls_impersonate"),
                stop_on_assertion_failure=bool(
                    args.get("stop_on_assertion_failure", False)),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "correlate_leads":
            return adapter.correlate_leads(run_id=args["run_id"])
        if name == "audit_schema":
            return adapter.audit_schema(
                run_id=args.get("run_id"),
                intent_id=args.get("intent_id"),
                worker_id=args.get("worker_id"),
                claim_token=args.get("claim_token"),
                spec=args.get("spec"),
                url=args.get("url"),
                headers=args.get("headers"),
                base_url=str(args.get("base_url") or ""),
                generate_recipes=bool(args.get("generate_recipes", True)),
                execute_recipes=bool(args.get("execute_recipes", False)),
                max_recipe_steps=(
                    int(args["max_recipe_steps"])
                    if args.get("max_recipe_steps") is not None else 20
                ),
                session_id=args.get("session_id"),
                include_lasr_headers=bool(args.get("include_lasr_headers", True)),
                tls_impersonate=args.get("tls_impersonate"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "audit_compliance":
            return adapter.audit_compliance(
                run_id=args["run_id"],
                intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                mode=str(args.get("mode") or "csrf"),
                url=args["url"],
                method=str(args.get("method") or "POST"),
                headers=args.get("headers"),
                json_body=args.get("json_body"),
                body=args.get("body"),
                csrf_header=str(args.get("csrf_header") or ""),
                csrf_field=str(args.get("csrf_field") or ""),
                actor_b_csrf_token=str(args.get("actor_b_csrf_token") or ""),
                untrusted_origin=str(
                    args.get("untrusted_origin") or "https://untrusted-audit.invalid"
                ),
                test_content_type_downgrade=bool(
                    args.get("test_content_type_downgrade", True)
                ),
                session_id=args.get("session_id"),
                param_name=str(args.get("param_name") or ""),
                expected_api_prefix=str(args.get("expected_api_prefix") or ""),
                control_records=args.get("control_records"),
                probe_records=args.get("probe_records"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "audit_web_hygiene":
            return adapter.audit_web_hygiene(
                run_id=args["run_id"],
                intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                mode=str(args.get("mode") or "headers"),
                url=args["url"],
                headers=args.get("headers"),
                session_id=args.get("session_id"),
                check_metadata_paths=bool(args.get("check_metadata_paths", False)),
                main_app_origin=str(args.get("main_app_origin") or ""),
                redirect_params=args.get("redirect_params"),
                audit_host=str(args.get("audit_host") or "untrusted-audit.invalid"),
                check_forwarding_headers=bool(
                    args.get("check_forwarding_headers", True)
                ),
                suffixes=args.get("suffixes"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "analyze_source":
            return adapter.analyze_source(
                source=args.get("source"),
                filename=str(args.get("filename") or "snippet.py"),
                language=str(args.get("language") or ""),
                path=args.get("path"),
                languages=args.get("languages"),
                git_diff=str(args.get("git_diff") or ""),
                output_format=str(args.get("output_format") or "json"),
                max_files=(
                    int(args["max_files"])
                    if args.get("max_files") is not None else 200
                ),
                max_file_bytes=(
                    int(args["max_file_bytes"])
                    if args.get("max_file_bytes") is not None else 262_144
                ),
                max_findings=(
                    int(args["max_findings"])
                    if args.get("max_findings") is not None else 200
                ),
                run_id=args.get("run_id"),
                intent_id=args.get("intent_id"),
                worker_id=args.get("worker_id"),
                claim_token=args.get("claim_token"),
                kind=args.get("kind") or "log",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "exploit_payloads":
            return adapter.exploit_payloads(
                bug_class=str(args.get("bug_class") or "sqli"),
                dbms=str(args.get("dbms") or "mysql"),
                columns=(
                    int(args["columns"])
                    if args.get("columns") is not None else 4
                ),
                union_query=str(args.get("union_query") or ""),
                delay=(
                    float(args["delay"])
                    if args.get("delay") is not None else 3.0
                ),
                command=str(args.get("command") or ""),
                marker=str(args.get("marker") or ""),
                target_file=str(args.get("target_file") or "/etc/passwd"),
                oob_url=str(args.get("oob_url") or ""),
                engine=str(args.get("engine") or "auto"),
                serializer=str(args.get("serializer") or "auto"),
                gadget_chain=str(args.get("gadget_chain") or ""),
                technique=str(args.get("technique") or "both"),
                host=str(args.get("host") or "vulnerable-website.com"),
                path=str(args.get("path") or "/"),
            )
        if name == "exploit_verify":
            return adapter.exploit_verify(
                run_id=args["run_id"],
                intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                mode=str(args.get("mode") or ""),
                url=args["url"],
                parameter=str(args.get("parameter") or ""),
                inject_in=str(args.get("inject_in") or ""),
                method=str(args.get("method") or ""),
                headers=args.get("headers"),
                body=args.get("body"),
                json_body=args.get("json_body"),
                body_template=str(args.get("body_template") or ""),
                content_type=str(args.get("content_type") or ""),
                dbms=str(args.get("dbms") or "mysql"),
                columns=(
                    int(args["columns"])
                    if args.get("columns") is not None else 4
                ),
                union_query=str(args.get("union_query") or ""),
                delay=(
                    float(args["delay"])
                    if args.get("delay") is not None else 2.5
                ),
                command=str(args.get("command") or ""),
                target_file=str(args.get("target_file") or "/etc/passwd"),
                expect_regex=str(args.get("expect_regex") or ""),
                oob_url=str(args.get("oob_url") or ""),
                engine=str(args.get("engine") or "auto"),
                serializer=str(args.get("serializer") or "auto"),
                gadget_chain=str(args.get("gadget_chain") or ""),
                technique=str(args.get("technique") or "both"),
                success_marker=str(args.get("success_marker") or ""),
                oob_hits=(list(args.get("oob_hits") or ())
                          if isinstance(args.get("oob_hits"), list) else None),
                allow_raw_protocols=bool(
                    args.get("allow_raw_protocols", False)),
                max_payloads=(
                    int(args["max_payloads"])
                    if args.get("max_payloads") is not None else 16
                ),
                session_id=args.get("session_id"),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
                kind=args.get("kind") or "response",
                idempotency_key=args.get("idempotency_key"),
            )
        if name == "poll_mailbox":
            return adapter.poll_mailbox(
                mailbox=args["mailbox"],
                mode=str(args.get("mode") or "verify"),
                tag=str(args.get("tag") or "test"),
                to_address=str(args.get("to_address") or ""),
                sender=str(args.get("sender") or ""),
                subject_contains=str(args.get("subject_contains") or ""),
                since_seconds=(
                    float(args["since_seconds"])
                    if args.get("since_seconds") is not None else 900.0
                ),
                wait_seconds=(
                    float(args["wait_seconds"])
                    if args.get("wait_seconds") is not None else 0.0
                ),
                folders=args.get("folders"),
                include_spam=bool(args.get("include_spam", True)),
                max_messages=(
                    int(args["max_messages"])
                    if args.get("max_messages") is not None else 25
                ),
                vault_path=args.get("vault_path"),
                run_id=args.get("run_id"),
            )
        if name == "sitemap":
            return adapter.sitemap(
                run_id=args["run_id"],
                host=str(args.get("host") or ""),
                method=str(args.get("method") or ""),
                untested_only=bool(args.get("untested_only", False)),
                limit=(
                    int(args["limit"])
                    if args.get("limit") is not None else 500
                ),
            )
        if name == "search_evidence":
            return adapter.search_evidence(
                run_id=args["run_id"],
                query=args["query"],
                regex=bool(args.get("regex", False)),
                host=str(args.get("host") or ""),
                method=str(args.get("method") or ""),
                status=(
                    int(args["status"])
                    if args.get("status") is not None else None
                ),
                tool=str(args.get("tool") or ""),
                limit=(
                    int(args["limit"])
                    if args.get("limit") is not None else 25
                ),
                snippet_chars=(
                    int(args["snippet_chars"])
                    if args.get("snippet_chars") is not None else 240
                ),
            )
        if name == "export_har":
            return adapter.export_har(
                run_id=args["run_id"],
                host=str(args.get("host") or ""),
                limit=(
                    int(args["limit"])
                    if args.get("limit") is not None else 200
                ),
            )
        if name == "add_intents_batch":
            return adapter.add_intents_batch(
                packets=args.get("packets"),
                run_id=args.get("run_id"),
                from_sitemap_untested=bool(args.get("from_sitemap_untested", False)),
                from_correlate_leads=bool(args.get("from_correlate_leads", False)),
                max_intents=(
                    int(args["max_intents"])
                    if args.get("max_intents") is not None else 10
                ),
                budget=args.get("budget"),
                lease_seconds=(
                    int(args["lease_seconds"])
                    if args.get("lease_seconds") is not None else 180
                ),
            )
        if name == "match_components":
            return adapter.match_components(
                run_id=args.get("run_id"),
                manifest_paths=args.get("manifest_paths"),
                components=args.get("components"),
                ghsa_path=args.get("ghsa_path"),
                kev_path=args.get("kev_path"),
                epss_path=args.get("epss_path"),
                allow_online=bool(args.get("allow_online", False)),
                timeout=(
                    float(args["timeout"])
                    if args.get("timeout") is not None else 10.0
                ),
            )
        if name == "lessons":
            return adapter.lessons(
                action=str(args.get("action") or "recall"),
                query=str(args.get("query") or ""),
                title=str(args.get("title") or ""),
                lesson=str(args.get("lesson") or ""),
                tags=args.get("tags"),
                stack=args.get("stack"),
                bug_class=str(args.get("bug_class") or ""),
                outcome=str(args.get("outcome") or "confirmed"),
                target_hint=str(args.get("target_hint") or ""),
                run_id=args.get("run_id"),
                limit=int(args["limit"]) if args.get("limit") is not None else 6,
            )
        if name == "verify_write_restore":
            return adapter.verify_write_restore(
                run_id=args["run_id"],
                intent_id=args["intent_id"],
                worker_id=args["worker_id"],
                claim_token=args["claim_token"],
                read_url=args["read_url"],
                write_url=args["write_url"],
                field_path=args["field_path"],
                owner_session_id=args.get("owner_session_id"),
                attacker_session_id=args.get("attacker_session_id"),
                owner_headers=args.get("owner_headers"),
                attacker_headers=args.get("attacker_headers"),
                write_method=str(args.get("write_method") or "PATCH"),
                restore_method=args.get("restore_method"),
                body_template=args.get("body_template"),
                probe_value=args.get("probe_value"),
                include_lasr_headers=bool(args.get("include_lasr_headers", True)),
                tls_impersonate=args.get("tls_impersonate"),
                proxy_url=args.get("proxy_url"),
                timeout=float(args["timeout"]) if args.get("timeout") is not None else 10.0,
                max_bytes=int(args["max_bytes"]) if args.get("max_bytes") is not None else 65536,
                kind=str(args.get("kind") or "response"),
                idempotency_key=args.get("idempotency_key"),
            )
        raise HarnessError(f"unknown tool: {name}")

    def serve(self, stdin: TextIO, stdout: TextIO) -> None:
        for line in stdin:
            if not line.strip():
                continue
            try:
                message = json.loads(
                    line,
                    parse_constant=lambda value: (_ for _ in ()).throw(
                        ValueError(f"non-finite JSON constant: {value}")))
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                response: dict[str, Any] | None = self._error(
                    None, -32700, f"parse error: {exc}")
            else:
                try:
                    response = self.handle(message)
                except Exception as exc:
                    response = self._error(
                        None, -32603, f"internal error: {exc}"[:300])
            if response is not None:
                stdout.write(json.dumps(response, sort_keys=True, allow_nan=False) + "\n")
                stdout.flush()


def _coordinator_token(db_path: str) -> str:
    path = Path(str(db_path) + ".coordinator_token")
    token = secrets.token_hex(24)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        existing = path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
        path.chmod(0o600)
        path.write_text(token, encoding="utf-8")
        return token
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(token)
    return token


def serve_stdio(db_path: str, *, bound_run: str | None = None,
                 bound_intent: str | None = None,
                 bound_worker: str | None = None,
                 local_coordinator: bool = False,
                 toolset: str | None = None) -> None:
    effective_toolset = (
        toolset or os.environ.get("LASR_HARNESS_TOOLSET") or "full"
    ).strip().lower()
    if effective_toolset not in TOOLSET_PROFILES:
        raise HarnessError(
            f"unknown toolset {effective_toolset!r}; expected one of "
            + ", ".join(sorted(TOOLSET_PROFILES)))
    store = EventStore(db_path)
    scopes = [part.strip() for part in
              os.environ.get("LASR_HARNESS_ALLOWED_SCOPES", "").split(",")
              if part.strip()]
    bound_run = bound_run or os.environ.get("LASR_HARNESS_BOUND_RUN") or None
    bound_intent = (bound_intent or os.environ.get("LASR_HARNESS_BOUND_INTENT")
                     or None)
    bound_worker = (bound_worker or os.environ.get("LASR_HARNESS_BOUND_WORKER")
                     or None)
    env_local_coord = os.environ.get(
        "LASR_HARNESS_LOCAL_COORDINATOR", "").strip().lower() in {
            "1", "true", "yes", "on"}
    effective_local_coord = bool(local_coordinator or env_local_coord)
    token_path = str(db_path) + ".coordinator_token"
    instructions = (
        INSTRUCTIONS.replace("<db>.coordinator_token", token_path))
    bindings = [label for label, value in (
        ("run", bound_run), ("intent", bound_intent),
        ("worker", bound_worker)) if value]
    if bindings:
        instructions += (
            " This server is bound to "
            + ", ".join(f"{label}={value!r}" for label, value in (
                ("run", bound_run), ("intent", bound_intent),
                ("worker", bound_worker)) if value)
            + "; tool calls outside the binding are rejected.")
    adapter = HarnessAdapter(store)
    try:
        server = HarnessMCPServer(
            adapter,
            coordinator_token=_coordinator_token(db_path),
            allowed_scopes=scopes or None,
            instructions=instructions,
            bound_run=bound_run, bound_intent=bound_intent,
            bound_worker=bound_worker,
            local_coordinator=effective_local_coord,
            toolset=effective_toolset)
        server.serve(sys.stdin, sys.stdout)
    finally:
        adapter.close()
        store.close()


def _main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        prog="python3 -m lasr.harness_mcp",
        description="LASR harness MCP server over stdio")
    parser.add_argument("--db", required=True,
                        help="SQLite event/evidence database path")
    parser.add_argument("--bound-run", default=None,
                        help="reject tool calls outside this run id")
    parser.add_argument("--bound-intent", default=None,
                        help="reject tool calls outside this intent id")
    parser.add_argument("--bound-worker", default=None,
                        help="reject tool calls outside this worker id")
    parser.add_argument("--local-coordinator", action="store_true",
                        help="auto-fill coordinator_token server-side for trusted local stdio hosts (ignored when worker/intent-bound)")
    parser.add_argument("--toolset", default=None,
                        choices=sorted(TOOLSET_PROFILES),
                        help="active MCP toolset profile (default: LASR_HARNESS_TOOLSET or full)")
    args = parser.parse_args(argv)
    serve_stdio(args.db,
                 bound_run=args.bound_run or os.environ.get("LASR_BOUND_RUN") or None,
                 bound_intent=(args.bound_intent
                               or os.environ.get("LASR_BOUND_INTENT") or None),
                 bound_worker=(args.bound_worker
                               or os.environ.get("LASR_BOUND_WORKER") or None),
                 local_coordinator=bool(args.local_coordinator),
                 toolset=args.toolset)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
