---
name: lasr-hunter
description: Drive a LASR v0.7.0 harness hunt through the 59-tool lasr MCP server (--toolset core|recon|authz|browser|web|full): frozen scope, kill switch, closed-loop plan_next tactical advisor (utilization_scorecard + matched 1,015-item playbooks + pre-filled next_actions), Git-backed distilled memory + SQLite FTS5 BM25 search across packs/memory/evidence, full bundled pack & skill reader via research_knowledge(item_id/skill/list_packs), cross-hunt lessons, campaigns, intents (incl. artifact mode) & closed-loop batch seeding (from_plan_next/from_sitemap_untested/from_correlate_leads), claim leases with restart recovery, mutating HTTP/multipart/TLS & BLE GATT observation with WAF diagnostics, persistent sessions with auto-refresh, health checks & non-interactive SPA Bearer header capture, read-only IMAP/vault mailbox polling, multi-actor browser flows (incl. manual_login & SPA mount warnings) with HTTPS body capture, unified EventStore sitemap with third-party separation & TTDA quarantine, full-text & binary-offset evidence search, binary artifact ingestion, sanitized HAR export, component/CVE matching, safe write-and-restore IDOR verification, Phase 4/5 verification, compliance (CSRF read-back + CSPT path-param) & web hygiene engines, cross-file Python AST & multi-language static source linter, OpenAPI schema auditing with host-scoped shadow diff & recipe execution, declarative probe recipes with pre/post transforms, multi-chunk JS/SFCC analysis with vendor downranking, 20-rule offline lead correlation, auto OWASP/CWE/WSTG taxonomy, coverage, budgets, and the deterministic finding gate.
---

# LASR hunter skill (v0.7.0)

The host agent (and its model) is the brain; LASR is the durable state,
scope, observation, verification, and finding gate. Never rebuild LASR
state in chat.

Start the MCP server with optional toolset scoping (`--toolset core|recon|authz|browser|web|full`,
default `full` = all 59 tools; or `LASR_HARNESS_TOOLSET`):

```bash
lasr harness mcp --db lasr.db [--toolset core|recon|authz|browser|web|full] \
  [--bound-run <run-id>] [--bound-intent <intent-id>] [--bound-worker <worker-id>]
```

The coordinator token is the content of `<db>.coordinator_token` next to
the `--db` database (mode 600).

## Tools (59 total)

### Coordinator (6 — require `coordinator_token`)

| Tool | Role |
|---|---|
| `create_run` | Create a run and freeze target + scope (optional `auto_claim_worker` creates `explore-1`, claims it, and caches `claim_token` in one call) |
| `create_campaign` | Multi-host ROI ranking, launch grouping, frozen runs & template intents |
| `add_intent` | Add an intent from a task packet (narrows run scope only) |
| `add_intents_batch` | Atomically create up to 25 task packets, or auto-seed from `from_sitemap_untested=True` / `from_correlate_leads=True` (skipping TTDA-quarantined hosts) |
| `reopen` | Reopen a held/blocked intent, or stuck running intent with `force=True` |
| `record_finding` | Deterministic finding gate (EventStore `proof_level`, auto OWASP/CWE/WSTG & CVSS, controls, quote & duplicate check) |

### Worker core & lifecycle (8 — require `claim_token` except `claim`)

| Tool | Role |
|---|---|
| `claim` | Claim an intent; returns private fencing `claim_token` |
| `heartbeat` | Renew lease; report current-attempt `usage` (or incremental `usage_delta`) and `coverage_delta` (accepts entries inside frozen `run_scope`) |
| `observe_http` | Bounded HTTP (`GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS`), `body`/`json_body`/`body_base64`/`multipart`, `session_id` + auto-refresh, `identity_label`/`auth_fingerprints`, opt-in `tls_impersonate`, proxy & retries |
| `observe_batch` | Up to 50 sequential `observe_http` requests in one call: per-item EventStore evidence, `min_interval_ms` start-to-start pacing, default `session_id`, automatic stop on 410/429/5xx (or `stop_on_statuses=[]` to disable) |
| `record_evidence` | Store worker-supplied bytes (`harness_worker_evidence`, cannot confirm alone) |
| `release_claim` | Cleanly release an active lease back to `pending` for handoff |
| `complete_intent` | Atomically validate, store inline `evidence_items`, submit result & release lease |
| `submit_result` | Submit one result packet (`confirmed|held|rejected|blocked`) with `leads`, `usage`/`usage_delta`, and optional `allow_over_budget: true` on `held`/`blocked` handoff |

### Phase 4 & 5 verification, compliance, replay, recipes, protocol, IoT/BLE & packaging (18)

| Tool | Role |
|---|---|
| `import_session` | Persist mode-0600 actor profiles (Playwright `storageState`/headers/cookies + optional `refresh_spec` auto-refresh) & ingest HAR / Burp XML / cURL with object-ID harvesting |
| `replay_matrix` | Autorize-in-LASR cross-actor replay (+ `stripped_anon` & `method_overrides`) with soft-200/SPA noise filtering |
| `verify_write_restore` | Safe cross-actor write-IDOR proof: snapshot owner field, mutate as attacker, verify persistence, and always restore original value |
| `diff_evidence` | Normalize UUIDs/timestamps/tokens/volatile headers and semantically diff stored observations |
| `race_check` | Synchronized HTTP/1.1 last-byte barrier (`http11`) or HTTP/2 single-packet burst (`h2`), 2..20 requests |
| `verify_workflow` | Multi-step state-machine workflow checks (`normal|skip_step|replay_step|reorder_steps|cross_actor_step`) + invariants |
| `run_probe_recipe` | Declarative multi-step HTTP QA recipe (1..20 steps) via `observe_http` with variable extraction, assertions, diffs & per-step EventStore `evidence_refs` |
| `auth_audit` | Deterministic JWT, OAuth2/OIDC authorize URL, `Set-Cookie`, CSRF entropy/binding & live in-scope CORS check |
| `audit_compliance` | Live defensive compliance checks: `mode="csrf"` (missing/swapped token, untrusted `Origin`, `text/plain` downgrade) & `mode="cspt"` (SPA client path prefix hygiene) |
| `audit_web_hygiene` | Defensive HTTP hygiene checks: `headers` (CSP/framing/HSTS/nosniff/banners/diagnostics/metadata), `cache_isolation`, `redirect_host` (`.invalid` allowlist & forwarding headers), `upload_isolation` |
| `audit_graphql` | In-scope GraphQL audit: introspection, field suggestions, array batching, aliases, GET queries |
| `audit_cache` | In-scope cache header audit (`Cache-Control`/`Vary`/`Age`/`X-Cache`) & unkeyed forwarding-header persistence |
| `observe_websocket` | Scope-checked RFC 6455 `ws://`/`wss://` handshake and bounded frame exchange |
| `observe_ble` | Scope-checked BLE GATT observer (`scan`, `discover_gatt`, `read`, `write`, `notify`) capturing raw frames into EventStore + sitemap (requires `ble:<MAC>`/`ble:<name*>` in scope) |
| `oob_issue` / `oob_poll` | Mint EventStore-tracked OOB callback tokens/URLs and correlate interactions from feed text, evidence ref, or feed URL |
| `observe_browser` | Scope-checked shared per-run Camoufox `BrowserTool` with isolated `actor` contexts (`goto`, `click`, `fill`, `select`, `press`, `wait_for`, `manual_login`, `solve` (Cloudflare/Turnstile, AWS WAF, DataDome clearance: clicks the widget, waits for the clearance cookie, syncs it into the identity/WAF state), `captcha` (reCAPTCHA token mint; non-reCAPTCHA pages return `solve_action`), `fetch`, `run_flow`, `cookies`, `sync_session`, `set_identity`, `text`, `links`, `forms`, `eval`, `screenshot`, `network`, `xss_probe`, `xss_post_probe`, `xss_header_probe`, `xss_postmessage_probe`) |
| `export_poc` | Triager-ready package (`generic|hackerone|bugcrowd|intigriti`): sanitized dual-actor curl, stdlib Python replay script, diff summary, Triage Gate & CVSS 3.1 |

### Projections, surface, tactical planner, Git memory, static analysis, binary RE, knowledge, payload crafting & export (20)

| Tool | Role |
|---|---|
| `plan_next` | Closed-loop offline tactical planner over all run EventStore telemetry: returns `detected_stack`, `utilization_scorecard` (applicable vs missed lanes), matched playbooks from the 1,015 bundled items (with `read_call` & excerpts), `prior_target_memory`, prioritized `next_actions` with pre-filled `ready_arguments`, and enriched `recommended_intents` |
| `memory` | Git-backed distilled long-term hunt memory + incremental SQLite FTS5 BM25 search over redacted `targets/`, `lessons/`, `playbooks/`, and `runs/` (`status`, `search`, `read`, `sync_run`, `record_lesson`, `save_playbook`, `history`, `diff`) |
| `status` / `coverage` / `sitemap` / `list_runs` | Run projections (measured + `rate_limited_count`, `attempt_usage`/`prior_attempts_usage`, unified `sitemap` with TTDA `quarantined` status, `leads`, `blockers_summary`) |
| `poll_mailbox` | Strictly read-only IMAP/vault mailbox poll (INBOX + Spam by default) for OTP codes, in-scope activation links & plus-address aliases |
| `campaign_status` | Multi-run campaign progress, confirmed findings, promoted leads & starved hosts |
| `get_evidence` / `search_evidence` | Read back SHA-256 verified evidence slices (`unwrap_body=True`, disjoint paging) or full-text/regex/binary-offset (`0x` ASCII/UTF-16LE/`hex:`) search across all run, artifact & browser-network blobs (nonce-framed) |
| `ingest_artifacts` | Ingest a binary file or evidence folder into EventStore with SHA-256 hash, magic bytes, Shannon entropy, and extracted strings-with-offsets |
| `export_har` / `export_report` / `export_bundle` | Sanitized HAR 1.2 export (HTTP + browser responses), redacted report (`markdown|json|sarif`), and portable self-verifying audit bundle |
| `analyze_js` | Static JS/HTML hygiene analyzer (+ multi-chunk, `.map` source maps, minified column/offset, SFCC/Demandware routes, unsafe object merge, Next.js Server Actions) |
| `analyze_source` | Offline multi-language static security hygiene linter (+ cross-function & cross-file Python AST taint, NoSQLi/SSTI/XXE/Deserialization, `--git-diff`, SARIF 2.1.0) |
| `audit_schema` | OpenAPI 3.x / Swagger 2.0 spec parser, coverage-gap & shadow-endpoint diff, auto `probe_recipe` generator & optional `execute_recipes=True` safe runner |
| `match_components` | Fingerprint software components/versions from EventStore observations & manifests (`package.json`, `requirements.txt`, `go.mod`, `composer.json`, `Cargo.toml`) and match offline/OSV CVEs + KEV/EPSS |
| `correlate_leads` | Deterministic offline correlator over run leads, findings & coverage returning multi-signal checklists & recommended intents |
| `surface_diff` | Compare runs or surface snapshots to prioritize new routes, params, GraphQL ops, JS chunks & Server Actions |
| `track_marker` | `issue`/`scan`/`summary` benign `lasrmk_<hex>` markers for second-order & cross-actor propagation |
| `payload_lookup` | Offline curated payload cards by bug class/context/tech/WAF (reads the bundled payload packs); call BEFORE hand-crafting payloads |
| `compose_payload` | Offline dynamic payload composer: context-aware variants from a snippet + char_left/char_right, encoding, WAF filter and bug_class, returned in test_order |
| `research_knowledge` | Local-first research & full playbook reader over 1,015 bundled items (13 packs incl. Claude-BugHunter, Claude-Red, Trail of Bits, claude-bug-bounty) + built-in LASR skills (`item_id=...`, `skill=...`, `list_packs=True`, auto `read_top` excerpts) + optional SSRF-safe live advisory fallback |
| `lessons` | Cross-hunt redacted persistent lessons store (`recall`/`record`/`list`, auto-recalled on `create_run` and auto-recorded on confirmed findings) |

## Loop

1. **Scope & fast start**: run `create_run(..., auto_claim_worker="hunter")`
   (or `create_campaign` for multi-host swarms) with exact authorized scope
   to freeze scope, create `explore-1`, claim it, and cache `claim_token` in
   one call. Add focused follow-up intents via `add_intent` / `add_intents_batch`.
2. **Bootstrap auth & prioritize**: capture interactive sessions via
   `lasr sessions capture --url <login_url> --session-id actorA --db <db> --run-id <run_id>`
   or `import_session` (with optional `refresh_spec` auto-refresh) and
   HAR/Burp/cURL traffic; use `research_knowledge` and `surface_diff` to
   prioritize attack surface.
3. **Craft payloads, then observe & verify**: before probing a class call
   `payload_lookup(bug_class=..., context=..., tech=..., waf=...)` and
   `compose_payload(bug_class=..., snippet=..., char_left=..., char_right=..., encoding=..., waf=...)`,
   then `exploit_payloads`/`exploit_verify` for active classes; test strictly inside intent scope using
   `observe_http` (all 7 HTTP methods, JSON/raw/base64/multipart bodies,
   `session_id`, `identity_label`, opt-in `tls_impersonate`) and the
   specialized verifiers (`replay_matrix`, `diff_evidence`, `race_check`
   H1/H2, `verify_workflow`, `auth_audit`, `audit_graphql`,
   `audit_cache`, `observe_websocket`, `oob_issue`/`oob_poll`,
   `observe_browser`, `track_marker`). Inspect stored payloads with
   `get_evidence` before quoting; `heartbeat` usage and coverage.
4. **Complete or hand off**: finish atomically with `complete_intent`
   (or `submit_result`), preserving structured `leads` even when
   `blocked`/`held`, or call `release_claim` for clean handoff. A
   `confirmed` outcome needs linked `evidence_refs`, a distinct
   `negative_control_ref` (kind `negative_control`), and all
   `evidence_required` kinds.
5. **Gate & package**: as coordinator, run `record_finding` after a
   confirmed intent outcome — LASR computes `proof_level`
   deterministically from EventStore provenance and verifies the verbatim
   quote in external observation evidence. Read `status`, `coverage`, and
   `campaign_status` from LASR; use `reopen` (`force=True` for stuck
   leases) when blockers clear. Export verified findings via
   `export_poc`, `export_report`, and `export_bundle`.

## Field Playbook (avoid common friction)

- **Payload arsenal is mandatory, not optional:** never spray generic payload lists by hand. Use `payload_lookup(bug_class=..., context='<reflection/sink context>', tech='<stack>', waf='<vendor>')` then `compose_payload(bug_class=..., snippet='<observed snippet>', char_left=..., char_right=..., encoding=..., waf=...)` and run variants in `test_order`; for active classes call `exploit_payloads(bug_class=..., ...)` then `exploit_verify`. Read the matching skill playbook via `research_knowledge(skill='list')` → `skill='<name>'` (full text, never stop at search snippets). All offline: `payload_lookup`, `compose_payload`, `exploit_payloads`, `research_knowledge` are present in every toolset.
- **Mandatory verification order (depth floor before `held` — don't stop at raw `observe_http`):**
  1. Map surface cheaply first: `research_knowledge` (`allow_online=True` or `urls`), `analyze_js(discover_chunks=True)`, `match_components`, `audit_web_hygiene`, `audit_schema(execute_recipes=True)`, `auth_audit`, and `sitemap`.
  2. Batch multi-path API checks via `run_probe_recipe` (1..20 steps, `session_id`, custom `headers`, diffs) or `observe_batch` (up to 50 sequential `observe_http` items, `min_interval_ms` pacing, default `session_id`, stop on 410/429/5xx) instead of writing ad-hoc `/tmp/*.py` scripts outside EventStore.
  3. Fast human-auth handoff: never loop headless login on interactive SSO/MFA/anti-bot gates. After 2 failed attempts, stop and print `lasr sessions capture --url <login_url> --session-id actorA --db <db> --run-id <run_id>` for the operator.
  4. Export authenticated browser sessions directly into HTTP verifiers via `observe_browser(action="sync_session", action_args={"direction": "export", "session_id": "actorA", "actor": "alice", "headers": {...}})`.
  5. Exercise the built-in active verifiers (`replay_matrix`, `verify_write_restore`, `audit_compliance` CSRF/CSPT, `verify_workflow`, `race_check`, `audit_web_hygiene`).
- **Persistent session jars & error fields:** `session_id` cookie jars persist per run in a mode-0600 side-car file, so `observe_http`/`observe_batch`/`run_probe_recipe` keep target-set cookies across MCP restarts (`clear_session=true` still empties both memory and disk). Failed tool calls return `ok:false` with `error`, `message` and `details` — read those fields instead of guessing a cause.
- **Target stopped (410 / instance stopped) is a lifecycle signal, not a negative result:** when an observation returns `lifecycle_hint` with `kind="target_stopped"` (HTTP 410 or a body saying the lab instance has stopped), stop probing and ask the operator to restart/extend it. `status` also lists `lifecycle_hints` from stored evidence.
- **Split intents per hypothesis & stop-loss:** Create focused intents via `add_intent` / `add_intents_batch(from_sitemap_untested=True)` instead of reopening one intent repeatedly; send `usage_delta` and set `allow_over_budget: true` on `held`/`blocked` handoffs. Heed `shallow_close_warning`, `loop_warning`, and `recommended_next_action` returned on `submit_result`/`complete_intent`/`reopen`: pivot after 2 consecutive zero-evidence rounds or a business wall.
- **WAF block != application negative:** When `observe_http` returns `waf_blocked: true` (DataDome/Cloudflare/Akamai), retry with `tls_impersonate="chrome"` + `include_lasr_headers=False`, or run authenticated / TLS-bound multi-step flows directly inside LASR's shared Camoufox via `observe_browser` (`run_flow`, `fetch`, `select`, `wait_for`, `sync_session`, isolated `actor="alice"`/`"bob"`). For a challenge page (Cloudflare/Turnstile checkbox, AWS WAF, DataDome) call `observe_browser(action="solve", action_args={"url": ..., "vendor": "cloudflare|aws|datadome", "session_id": "alice"})`: it clicks the widget, waits for the clearance cookie and syncs it into the harness session jar for `session_id` so later `observe_http(session_id="alice")` requests stay cleared (per actor). An image-grid puzzle ("select all squares with ...") is handled offline with `lasr captcha grid --image challenge.png --prompt "Select all squares with curtains" [--solver-cmd ...] [--scores ...]`: it slices the image into tiles and returns click coordinates; attach an offline tile classifier via `--solver-cmd`. Only an interactive puzzle with no classifier needs a headed human solve.
- **Out-of-scope redirects:** Pass `follow_redirects: false` to `observe_http` to record `302` + `Location` safely without leaving frozen scope.
- **Keep `sitemap` truthful:** Ingest any externally captured HAR/Burp/cURL or browser `storageState` via `import_session` so endpoints enter `sitemap` and `replay_matrix`.

## Hard stops

- Never widen the frozen scope; a denied URL, port, or redirect is a
  stop signal, never a prompt to try a synonym or direct socket.
- Never submit to a program or spend money: human-only.
- Never paste secrets, `claim_token`, `coordinator_token`, or raw
  credentials into packets, chat, or worker-uploaded evidence.
