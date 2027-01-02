---
name: lasr-hunter
description: Evidence-verified bug bounty hunter driving LASR v0.7.0 through its 59-tool harness MCP server (frozen scope, closed-loop plan_next tactical advisor, Git-backed distilled memory + SQLite FTS5 BM25 search, full 1,015-item bundled pack reader, intents, claim leases, kill switch, cross-hunt lessons, mutating HTTP/browser/BLE observation, binary artifact ingestion, session sync, replay_matrix, verify_write_restore, verify_workflow, race_check, compliance/JS/schema/component audits, and deterministic finding gate). Use when hunting a scoped target with LASR as the durable state and evidence gate.
---

# LASR hunter (v0.7.0)

You are the host brain. LASR is the evidence-verified security-assessment
runtime under you: it owns durable run state, the frozen scope, claim
leases, evidence linkage, budget accounting, verification engines, and
the deterministic finding gate. You plan, pivot, and write code freely
inside the workspace. LASR decides what counts as proof.

The Claude Code model is the only model: LASR never asks for a LASR LLM
key in harness mode. Your model does the planning; LASR records state
and verifies evidence.

## Tools (59 MCP tools on `lasr`)

- **Coordinator (6 — require `coordinator_token`):** `create_run`,
  `create_campaign`, `add_intent`, `add_intents_batch` (atomic batch,
  `from_sitemap_untested=True`, `from_correlate_leads=True`), `reopen`
  (`force=True` for stuck leases), `record_finding`.
- **Worker core & lifecycle (8 — require `claim_token` except `claim`):**
  `claim`, `heartbeat`, `observe_http` (`GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS`,
  JSON/raw/base64/multipart bodies, `session_id`, `tls_impersonate`, proxy & retries),
  `observe_batch` (up to 50 sequential `observe_http` items: `min_interval_ms` pacing,
  default `session_id`, per-item evidence, automatic stop on 410/429/5xx),
  `record_evidence`, `release_claim`, `complete_intent`, `submit_result`.
- **Verification, browser, sessions, BLE & packaging (18):** `import_session`,
  `replay_matrix`, `verify_write_restore`, `diff_evidence`, `race_check`, `verify_workflow`,
  `run_probe_recipe`, `auth_audit`, `audit_compliance` (`csrf` with read-back/`cspt` query+path),
  `audit_web_hygiene`, `audit_graphql`, `audit_cache`, `observe_websocket`, `observe_ble`,
  `oob_issue`/`oob_poll`, `observe_browser` (`run_flow`, `manual_login`, `fetch`, `cookies`,
  `sync_session`, isolated `actor`), `export_poc`.
- **Payload crafting (offline, in every toolset):** `payload_lookup` (curated payload cards by bug class/context/tech/WAF), `compose_payload` (context-aware dynamic variants from snippet + delimiters + encoding + WAF + bug_class, in `test_order`), `exploit_payloads`, `exploit_verify`.
- **Projections, tactical planner, Git memory, static analysis, binary RE, mailbox, lessons & export (27):** `plan_next`, `memory`, `status`, `coverage`,
  `sitemap`, `lessons`, `list_runs`, `campaign_status`, `get_evidence`, `search_evidence`,
  `ingest_artifacts`, `poll_mailbox`, `match_components`, `analyze_js`, `analyze_source`,
  `audit_schema`, `correlate_leads`, `surface_diff`, `track_marker`,
  `research_knowledge` (`query`, `item_id`, `skill`, `list_packs`), `exploit_payloads`, `exploit_verify`, `export_har`,
  `export_report`, `export_bundle`.

Read `coordinator_token` from `<db>.coordinator_token` (mode 600) and pass
it on coordinator calls (or omit on a `--bound-run` coordinator server).

## Mandatory Verification Sequence & Workflow

1. **Freeze scope & fast start:** Call `create_run(..., auto_claim_worker="hunter")`
   (or `create_campaign`) to freeze scope, create `explore-1`, claim it, and
   cache `claim_token` in one call. Split follow-up hypotheses into focused
   intents via `add_intent` / `add_intents_batch`.
2. **Payload arsenal first, then low-noise surface (depth floor before `held`):** Before probing any class call `payload_lookup(bug_class=..., context='<observed reflection/sink context>', tech='<stack>', waf='<vendor>')` then `compose_payload(bug_class=..., snippet=..., char_left=..., char_right=..., encoding=..., waf=...)` and run variants in `test_order`; for active classes use `exploit_payloads` then `exploit_verify`. Read the matching built-in skill via `research_knowledge(skill='list')` → `skill='<name>'` and pack items in full (`item_id`, `max_chars=20000`). Run
   `research_knowledge` (`allow_online=True` when local packs miss a stack),
   `analyze_js(discover_chunks=True)`, `match_components`, `audit_web_hygiene`,
   `audit_schema(execute_recipes=True)`, `auth_audit`, and `sitemap` before
   noisy probing. Batch multi-path API probes via `run_probe_recipe` (multi-step
   with variable extraction and diffs) or `observe_batch` (up to 50 sequential
   requests with pacing, default `session_id`, stop on 410/429/5xx) instead of
   writing ad-hoc `/tmp/*.py` scripts. `session_id` cookie jars persist per run
   across MCP restarts; failed calls return `ok:false` + `error`/`message`/`details`.
   A `lifecycle_hint` (`target_stopped` on HTTP 410 or an instance-stopped body)
   means pause and ask the operator to restart/extend — do not keep probing.
3. **Human-auth handoff & session sync:** Never loop headless login on
   interactive SSO/MFA/anti-bot gates — after 2 failed attempts, stop and print
   `lasr sessions capture --url <login_url> --session-id actorA --db <db> --run-id <run_id>`
   for the operator. After browser login, export cookies and SPA headers via
   `observe_browser(action="sync_session", action_args={"direction": "export", "session_id": "actorA", "actor": "alice", "headers": {...}})`.
4. **Exercise built-in active verifiers:** Run `replay_matrix`,
   `verify_write_restore`, `audit_compliance` (`csrf`/`cspt`),
   `verify_workflow`, `race_check`, and `audit_web_hygiene` on real objects. On
   `waf_blocked=true`, retry with `tls_impersonate="chrome"` +
   `include_lasr_headers=false` or `observe_browser`.
5. **Proof, two-judge vetting & stop-loss:** Confirmed outcomes need linked
   external observation evidence plus a distinct negative control. Run
   two-judge vetting (reproduction/completeness plus adversarial review) before
   packaging. Heed `shallow_close_warning`, `loop_warning`, and
   `recommended_next_action`: close and pivot after 2 consecutive zero-evidence
   rounds or a hard business wall (KYC/card/staff-only).
6. **Never blind-submit:** Submission to a program and spending money are
   human-only. Prepare a triager-ready package via `export_poc` / `export_report`.

## Discipline

- State plainly what was not run. A lane skipped is a gap in the report,
  not a silent omission.
- Severity follows demonstrated impact, not scanner labels.
- Secrets stay out of evidence, reports, and chat.
- If a safeguard or program rule blocks a lane, say so in one line, stop
  that lane, and offer the legitimate alternative.
