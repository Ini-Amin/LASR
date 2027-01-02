---
name: lasr-harness-driver
description: Drive LASR v0.7.0 from an external agent host with coordinator and subagent workers, frozen scope, claim leases, mutating HTTP/multipart/TLS observation with WAF diagnostics, persistent sessions with auto-refresh, 50 MCP verification/replay/protocol/analysis tools (--toolset core|recon|authz|browser|web|full), read-only IMAP/vault polling, unified SiteMap with TTDA quarantine, full-text evidence search, sanitized HAR export, component/CVE matching, closed-loop batch intent seeding, auto OWASP/CWE/WSTG taxonomy, coverage, budgets, and the deterministic coordinator finding gate. Use when running a LASR harness hunt, orchestrating campaigns, delegating intents to subagents, recording evidence, or verifying and packaging findings.
---

# LASR Harness Driver (v0.7.0)

LASR is the durable state, observation, verification, and finding gate.
The host agent is the brain and loop. Do not rebuild planner, scope,
evidence, session, coverage, budget, or verifier state in chat. Every
state change goes through the LASR harness CLI or the 59-tool MCP server
over the same `HarnessAdapter` service.

## Roles

- Coordinator: creates runs (`create_run`) or multi-host swarm campaigns
  (`create_campaign`), freezes scope, writes intents, spawns workers,
  reads `status` / `coverage` / `campaign_status`, reopens held/blocked
  or stuck running intents (`reopen` / `force=True`), runs the
  deterministic `record_finding` gate, and exports reports/PoCs. The
  coordinator does not claim worker intents.
- Worker subagent: claims exactly one intent (`claim`), works strictly
  inside that intent scope, heartbeats, gathers external observations
  (`observe_http` and Phase 4/5 verification engines), preserves leads,
  and finishes via `complete_intent` or `submit_result` (or hands back a
  lease cleanly via `release_claim`).
- LASR: owns event-sourced run/intent/campaign state, claim leases and
  fencing tokens, idempotency, evidence provenance, persistent actor
  sessions (mode 0600 outside EventStore), measured + self-reported
  coverage and usage, scope checks, NetworkGuard DNS pinning, HTTP/H2/
  WebSocket/browser observation, deterministic proof levels, and finding
  verification.

## Surfaces

### CLI (one JSON object per command)

```bash
lasr harness create-run --db lasr.db --run-id run-1 \
  --target example.invalid --scope example.invalid,*.example.invalid
lasr harness add-intent --db lasr.db --packet task-packet.json
lasr harness claim --db lasr.db --run-id run-1 --intent-id intent-1 \
  --worker-id worker-1 --idempotency-key claim-intent-1-worker-1
lasr harness heartbeat --db lasr.db --run-id run-1 --intent-id intent-1 \
  --worker-id worker-1 --claim-token <token> \
  --idempotency-key heartbeat-intent-1-1 \
  --usage-json '{"tool_calls":2,"minutes":1,"tokens":100}' \
  --coverage-json '[{"host":"api.example.invalid","method":"POST","path":"/objects/1","test_class":"access_control","status":"tested"}]'
lasr harness observe-http --db lasr.db --run-id run-1 \
  --intent-id intent-1 --worker-id worker-1 --claim-token <token> \
  --method POST --url https://api.example.invalid/objects/1 \
  --json-body '{"role":"admin"}' --session-id actor_b \
  --identity-label actor_b --kind response
lasr harness record-evidence --db lasr.db --run-id run-1 \
  --intent-id intent-1 --worker-id worker-1 --claim-token <token> \
  --file notes.txt --kind log --media-type text/plain \
  --idempotency-key evidence-intent-1-notes
lasr harness complete-intent --db lasr.db --result result-packet.json \
  --worker-id worker-1 --claim-token <token> \
  --evidence-items-json '[{"kind":"reproduction","content_text":"repro notes"}]'
lasr harness submit-result --db lasr.db --result result-packet.json \
  --worker-id worker-1 --claim-token <token>
lasr harness release-claim --db lasr.db --run-id run-1 --intent-id intent-1 \
  --worker-id worker-1 --claim-token <token> --reason "handoff"
lasr harness reopen --db lasr.db --run-id run-1 --intent-id intent-2 \
  --reason "coordinator supplied the missing test account" \
  --idempotency-key reopen-intent-2-1 [--force]
lasr harness record-finding --db lasr.db --run-id run-1 \
  --intent-id intent-1 --finding finding.json \
  --idempotency-key finding-intent-1
lasr harness status --db lasr.db --run-id run-1
lasr harness coverage --db lasr.db --run-id run-1
lasr harness list-runs --db lasr.db
lasr harness get-evidence --db lasr.db --run-id run-1 --evidence-ref sha256:<hex>
lasr harness export-report --db lasr.db --run-id run-1 --format markdown --out report.md
lasr harness export-bundle --db lasr.db --run-id run-1 --out bundle.json
```

### MCP stdio JSON-RPC (59 tools, `--toolset core|recon|authz|browser|web|full`)

```bash
lasr harness mcp --db lasr.db [--toolset core|recon|authz|browser|web|full] \
  [--bound-run <run-id>] [--bound-intent <intent-id>] [--bound-worker <worker-id>]
```

Toolset profiles (also configurable via `LASR_HARNESS_TOOLSET`):
- `core` (18): minimal run/intent/lease/evidence/observation/status/report
  surface plus the offline arsenal (`payload_lookup`, `compose_payload`,
  `exploit_payloads`, `research_knowledge`).
- `recon` (26): focused worker preset for surface discovery, JS/schema/hygiene
  auditing, `match_components`, `search_evidence`, payload crafting, and unified `sitemap`.
- `authz` (32): focused worker preset for multi-actor replay, workflow/race
  checks, `poll_mailbox`, `search_evidence`, compliance/auth audits and payload crafting.
- `browser` (26): focused worker preset for multi-actor `observe_browser`
  flows, `sync_session`, `poll_mailbox`, `search_evidence`, JS/CSPT, `sitemap`, payload crafting.
- `web` (47): `core` plus web/API verification, session/replay, mailbox,
  sitemap, `search_evidence`, `export_har`, `match_components`, auth, GraphQL,
  cache, concurrency, workflow, and packaging tools.
- `full` (default): all **59 MCP tools**, adding multi-host campaign
  orchestration, batch intent seeding, browser automation, WebSocket, OOB,
  and knowledge research.

Prefer MCP when the host has an MCP client; otherwise use CLI JSON.
Never mix a second state store.

#### Full 59-tool inventory

- **Coordinator (6, require `coordinator_token` from `<db>.coordinator_token`)**:
  `create_run`, `add_intent`, `add_intents_batch` (atomic batch,
  `from_sitemap_untested=True`, or `from_correlate_leads=True`, auto-skipping
  TTDA-quarantined hosts), `reopen` (`force=True` releases stuck running
  leases), `record_finding` (with auto OWASP/CWE/WSTG taxonomy & duplicate
  detection), `create_campaign`.
- **Worker core & lifecycle (8, require `claim_token` except `claim`)**:
  `claim`, `heartbeat`, `record_evidence`, `observe_http`, `observe_batch`
  (up to 50 sequential `observe_http` items with `min_interval_ms` pacing,
  default `session_id`, per-item evidence, stop on 410/429/5xx),
  `submit_result`, `release_claim`, `complete_intent`.
- **Projections, evidence & export (10)**:
  `status`, `coverage`, `sitemap`, `list_runs`, `get_evidence`,
  `search_evidence` (full-text/regex over run blobs & browser network),
  `export_har` (sanitized HAR 1.2), `export_report` (`markdown|json|sarif`),
  `export_bundle`, `campaign_status`.
- **Payload crafting (offline, present in every toolset)**:
  `payload_lookup` (curated cards by bug_class/context/tech/WAF),
  `compose_payload` (dynamic context-aware variants in `test_order`),
  `exploit_payloads`, `exploit_verify`.
- **Knowledge, static analysis & surface intelligence (10)**:
  `research_knowledge`, `match_components` (EventStore/manifest fingerprinting
  -> offline/OSV CVEs), `surface_diff`, `track_marker`, `analyze_js`
  (+ multi-chunk, source-map & SFCC URL discovery), `analyze_source` (offline
  multi-language static security hygiene linter + cross-file Python AST taint,
  `--git-diff`, SARIF 2.1.0), `audit_schema`
  (OpenAPI/Swagger coverage-gap + optional `execute_recipes=True`),
  `correlate_leads`, `poll_mailbox` (read-only IMAP/vault INBOX+Spam OTP/link lookup).
- **Phase 4 & 5 verification, compliance, replay, recipes, protocol & packaging engines (16)**:
  `import_session`, `replay_matrix`, `diff_evidence`, `race_check`
  (HTTP/1.1 & HTTP/2 single-packet), `verify_workflow`,
  `run_probe_recipe`, `auth_audit`, `audit_compliance` (`csrf` / `cspt`),
  `audit_web_hygiene` (`headers` / `cache_isolation` / `redirect_host` /
  `upload_isolation`), `audit_graphql`, `audit_cache`,
  `observe_websocket`, `oob_issue`, `oob_poll`, `observe_browser`
  (shared per-run Camoufox context + `run_flow`, `fetch`, `select`,
  `wait_for`, `cookies`, `sync_session`), `export_poc` (`generic|hackerone|bugcrowd|intigriti`).

## Coordinator workflow

1. Confirm authorization and exact scope before starting. Use
   `create_run` for a single target or `create_campaign` for multi-host
   swarms (ranks targets by ROI, groups hosts, freezes per-group runs,
   and seeds worker intents from built-in templates: `recon_surface`,
   `authz_idor`, `business_logic`, `identity_sso`, `mobile_apk`,
   `whitebox_re`). Scope is frozen at run creation; wildcards match
   subdomains (not apex), path entries narrow by prefix, and scheme/port
   pinning is enforced strictly.
2. Split work into intents one worker can finish inside budget. Each
   task packet has `schema_version: "0.1.0"`, `run_id`, `intent_id`,
   `idempotency_key`, `target`, `scope`, `objective`, `constraints`,
   `budget {tool_calls, minutes, tokens}`, `evidence_required`, and
   `lease_seconds` (30 to 86400). Intent scope may only narrow run scope.
3. Spawn workers in parallel only for independent intents. Optionally
   bind each worker MCP process with `--bound-run`, `--bound-intent`,
   `--bound-worker`, and `--toolset web|core`. Workers never receive
   `coordinator_token` and never call `record_finding`.
4. Read `status`, `coverage`, and `campaign_status` from LASR (including
   `measured_usage`, `measured_coverage`, `leads`, and `blockers_summary`),
   not from worker narrative. Reopen held/blocked intents with a reason
   that clears the blocker; use `reopen(..., force=True)` if a worker
   crashed while holding an active lease. Terminal `confirmed`/`rejected`
   intents cannot reopen.
5. For a confirmed candidate outcome, run `record_finding` as
   coordinator. LASR computes `proof_level` deterministically from
   EventStore provenance and checks active-review controls plus
   independent verbatim quote verification.
6. Package verified findings with `export_poc` (sanitized dual-actor
   `curl`, stdlib Python replay script, normalized differential summary,
   Triage Gate verdict, CVSS 3.1 check), `export_report` (`markdown`,
   `json`, or `sarif`), and `export_bundle` (self-verifying audit JSON).

## Worker workflow (Phase 4 & 5)

1. **Claim once**: call `claim` with a stable `idempotency_key`. Keep
   `claim_token` private — never put it in chat, packets, evidence, or
   summaries. If you cannot finish, call `release_claim` so another
   worker can immediately pick up the intent.
2. **Bootstrap sessions & traffic (`import_session`)**: persist named
   actor profiles (mode 0600 outside EventStore) from Playwright
   `storageState`, headers, or cookies — with optional `refresh_spec`
   for automatic session refresh when tokens expire — and/or ingest HAR,
   Burp XML, or cURL captures to harvest candidate object IDs.
3. **Research & diff surface**: query local bundled packs (and optional
   SSRF-safe online advisories) with `research_knowledge`; compare runs
   or snapshots with `surface_diff` to prioritize newly added routes,
   parameters, GraphQL operations, JS chunks, and Server Actions.
4. **Observe HTTP directly (`observe_http`)**: supports all 7 HTTP
   methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`),
   request bodies (`body`, `json_body`, `body_base64`, and `multipart`
   `{fields, files}` up to 256 KiB), stateful `session_id` cookie jars
   hydrated from persisted profiles with auto-refresh support, caller
   `User-Agent`, opt-in `tls_impersonate` (browser TLS/HTTP2 profiles
   via `curl_cffi`, falling back cleanly when unavailable), `proxy_url`,
   bounded retries on 429/503, `identity_label`, and run-salted
   `auth_fingerprints` proving distinct actors while redacting secrets.
5. **Run specialized Phase 4 & 5 verification engines**:
   - **Access control & differential oracle**: run `replay_matrix` to
     replay captured requests across named actors, `stripped_anon`, and
     optional `method_overrides` with soft-200/SPA filtering; compare
     stored evidence refs with `diff_evidence` (normalizes UUIDs,
     timestamps, tokens, volatile headers).
   - **Concurrency & business logic**: run `race_check` with
     `protocol="http11"` (last-byte barrier) or `protocol="h2"`
     (HTTP/2 single-packet multiplexed burst, 2..20 requests); run
     `verify_workflow` (`normal`, `skip_step`, `replay_step`,
     `reorder_steps`, `cross_actor_step`) with deterministic invariants.
   - **Protocol, GraphQL & cache auditing**: run `auth_audit` (JWT,
     OAuth2/OIDC authorize URL, `Set-Cookie`, CSRF entropy/binding,
     live in-scope CORS reflection), `audit_graphql` (introspection,
     field suggestions, array batching, aliases, GET queries), and
     `audit_cache` (shared-cache headers and unkeyed forwarding-header
     reflection/persistence).
   - **WebSocket, OOB, browser & second-order tracking**: run
     `observe_websocket` (RFC 6455 `ws://`/`wss://` frame exchange),
     `oob_issue` + `oob_poll` (blind SSRF/XXE/stored callback
     correlation), `observe_browser` (scope-checked Camoufox actions
     including `goto`, `forms`, `eval`, `screenshot`, `network`,
     `xss_probe`, `xss_postmessage_probe`), and `track_marker`
     (`issue`/`scan`/`summary` benign `lasrmk_<hex>` markers for
     second-order and cross-actor propagation).
   - **Read back stored blobs**: call `get_evidence` (`unwrap_body=True`)
     to inspect SHA-256 verified observation payloads before quoting.
6. **Record worker artifacts sparingly**: use `record_evidence` only for
   worker-produced logs, notes, or local fixture output. Its provenance
   is `harness_worker_evidence` (agent-controlled) and alone cannot
   confirm a finding.
7. **Heartbeat & finish atomically**: `heartbeat` before lease expiry
   with cumulative `usage` and structured `coverage_delta`
   (`{host, method, path, test_class, status}`). Prefer `complete_intent`
   (or `submit_result`) to pre-validate claim/budget/`evidence_required`,
   attach optional inline `evidence_items`, preserve structured `leads`
   (retained even on `blocked`/`held` outcomes), and release the lease.
   A `confirmed` outcome requires non-empty `evidence_refs`, a distinct
   `negative_control_ref` recorded with kind `negative_control`, and all
   kinds declared in `evidence_required`.

## Transport consistency (Camoufox / TLS / UA / proxy)

- Camoufox = **Firefox TLS (NSS)**. You cannot make its TLS handshake
  look like Chrome; do not try. Pairing a Chrome User-Agent override
  with the Firefox engine is a detectable contradiction - only use it
  for UA-keyed login mapping, never as the session identity.
- Camoufox-origin sessions: replay with `tls_impersonate=firefox`
  (auto-inherited from the synced session profile) and the same proxy
  the browser used. Pure API/fetch lanes may use Chrome TLS
  (curl_cffi) only with a Chrome UA and the same egress proxy.
- Never mix UA family and TLS family inside one session;
  `transport_mismatch_warning` in an observation means stop and fix
  the pairing instead of submitting findings from that context.
- Captcha minting is single-flight (headed backend + persistent
  profile lock). Tokens are bound to their minting context
  (UA/TLS/proxy/cookies) in the vault - submit from the same
  profile/IP promptly; expected TTL is about two minutes.

## Evidence and finding gate

- Evidence refs are `sha256:<hex>` linked to the intent. Quote verbatim
  substrings verified via `get_evidence`; never invent refs or quotes.
- Finding JSON needs `finding_id`, `title`, `severity`, `description`,
  `verification_method`, `evidence_ref`, verbatim `evidence_quote`,
  `proof_level` (at least 3), unprivileged `caller_privilege`,
  `upstream_verified: true`, empty `stubbed_components`, and a distinct
  `negative_control_ref`.
- LASR computes `proof_level` deterministically from EventStore
  provenance:
  - `1` (`self_attested`): worker-uploaded bytes only (holds at gate).
  - `2` (`lasr_single_observation`): one LASR observation without a
    LASR-observed negative control (capped below 3).
  - `3` (`lasr_dual_observation` / `lasr_cross_identity_diff`): both
    finding evidence and distinct negative control come from LASR
    external-observation tools (`observe_http`, `race_check`,
    `verify_workflow`, `replay_matrix`, `audit_graphql`, `audit_cache`,
    `observe_websocket`, `observe_browser`), upgraded to
    `lasr_cross_identity_diff` when `auth_fingerprints` or
    `identity_label` prove distinct actors.
- Sensitive headers, cookies, query keys, and sensitive JSON fields are
  redacted in stored evidence and events; non-secret `auth_fingerprints`
  prove credential differences without leaking secrets. Target-derived
  MCP results carry `_untrusted: true` and are nonce-framed in the text
  channel.

## Scope and network safety

- Private and loopback destinations are allowed only when the exact host
  is explicitly present in both frozen run scope and intent scope (local
  lab). Public hostnames resolving to private IPs are blocked by
  `NetworkGuard` DNS pinning.
- Strict port pinning applies across HTTP, H2, and WebSocket tools:
  `https://host` pins 443, `http://host` pins 80, bare non-loopback
  hosts allow 80/443, and `:port` or `:*` widens explicitly.
- Redirects are followed manually up to 5 hops while every hop stays in
  run and intent scope, preserves port, and does not downgrade `https`
  to `http`. `301`/`302`/`303` downgrade mutating methods to `GET`;
  cross-host redirects strip sensitive headers.
- Request bodies are capped at 256 KiB; response bodies are capped at
  1 MiB (marked `truncated`); timeout is capped at 30 seconds across
  the full redirect/retry chain; `race_check` is bounded to 2..20
  requests. Leases are fenced again after network I/O before evidence
  is committed.
- Scope denial is a stop signal for that URL, never a prompt to try a
  synonym, alternate host, or direct socket.

## Field Playbook (WAF, Multi-Step Browser, Intent Hygiene)

- Split hypotheses into focused intents via `add_intent` or `add_intents_batch(from_sitemap_untested=True)` rather than reopening one intent across many rounds; send `usage_delta` and set `allow_over_budget: true` on `held`/`blocked` handoffs.
- Map stack & surface first (`research_knowledge` with `allow_online=True` or `urls` when local packs lack a stack, `analyze_js(discover_chunks=True)`, `audit_schema`, `sitemap`).
- Separate edge WAF blocks (`waf_blocked: true`) from origin negatives: retry with `tls_impersonate="chrome"` + `include_lasr_headers=False` (supported across `observe_http`, `replay_matrix`, `verify_workflow`, `run_probe_recipe`, `analyze_js`), or run authenticated / TLS-bound multi-step flows inside LASR's shared Camoufox via `observe_browser` (`run_flow`, `fetch`, `select`, `wait_for`, `sync_session`, multi-`actor`).
- Use `follow_redirects: false` on `observe_http` when inspecting endpoints that redirect to out-of-scope hosts (e.g. SSO/registration).
- Ingest external HAR/Burp/`storageState` captures via `import_session` so endpoints enter `sitemap` and `replay_matrix`.

## Honest limits

- Budget accounting in `heartbeat`/`submit_result` is self-reported by
  the worker and checked at report time, alongside LASR's
  `measured_usage` / `measured_coverage` counters; there is no
  real-time stuck brake inside external host loops, so the coordinator
  must monitor `status` and use `reopen(..., force=True)` if needed.
- Optional extras (`curl_cffi` for `tls_impersonate`, `camoufox` for
  `observe_browser`) are not required by core stdlib LASR and degrade
  with explicit fallback/unavailable status when uninstalled.
- Persistent session profiles live in mode-0600 files next to `--db`
  outside EventStore; `oob_poll` requires an operator-configured OOB
  callback base or supplied feed.
- Projection rebuild scans the event log per operation. Fine at current
  scale, not yet indexed for very large stores.
- Claim tokens are never written to events or status. After lease
  expiry, an old worker is fenced out and cannot write evidence or
  results for a takeover attempt.
