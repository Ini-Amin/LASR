# LASR harness (external agent hosts — v0.7.0)

The harness lets an external host agent (for example OpenCode, Claude Code,
Antigravity, or Muse with subagents) drive LASR state without LASR
duplicating the host loop. The host is the brain; LASR owns durable
run/intent/campaign state, immutable scope, claim leases, persistent actor
sessions, external observation and verification engines, evidence linkage,
budget accounting, and the deterministic finding gate.

## Design mapping

- State is event-sourced in the existing `EventStore`
  (`harness.run_created`, `harness.intent_created`,
  `harness.intent_claimed`, `harness.intent_heartbeat`,
  `harness.intent_released`, `harness.evidence_recorded`,
  `harness.intent_result`, `harness.intent_reopened`, plus `hunt.finding`,
  `campaign.created`, `campaign.lead_promoted`, `oob.token`, and marker
  events). Status is a projection rebuilt from events; there is no second
  harness database.
- Claim leases use `MutationLeaseManager` with resource
  `harness:{run_id}:{intent_id}`. The fencing token is returned only to
  the lease holder. Heartbeat, evidence recording, observation/verifier
  calls, lease release, and result submission call `assert_held`; a worker
  whose lease expired or was taken over is rejected.
- Idempotency uses `EventStore.append` keys derived explicitly:
  `harness:run:{run_id}`, `harness:intent:{run_id}:{intent_id}`,
  `harness:claim:{caller_key}`, `harness:heartbeat:{caller_key}`,
  `harness:evidence:{caller_key}`, `harness:observation:{caller_key}`,
  `harness:result:{packet_idempotency_key}`,
  `harness:reopen:{caller_key}`, `harness:finding:{caller_key}`, plus
  per-verifier keys (`harness:workflow:*`, `harness:replay_matrix:*`,
  `harness:ws:*`, `harness:browser:*`, etc.). Identity payloads are
  deterministic: no timestamps, lease tokens, or changing usage. Reusing
  a key with a different payload raises `IdempotencyConflict`. A claim
  replay returns the live fencing token only when the caller presents the
  matching active token; after expiry it returns
  `claim_token: null, lease_active: false`.
- Evidence uses `EventStore.put_evidence` / `get_evidence`. Worker-
  supplied bytes (`record_evidence`) carry honest provenance
  `harness_worker_evidence` and are agent-controlled artifacts: hash-bound
  and linked to the intent, but not an external observation for the
  independent verifier. LASR's external-observation tools (`observe_http`,
  `race_check`, `verify_workflow`, `replay_matrix`, `audit_graphql`,
  `audit_cache`, `observe_websocket`, `observe_browser`) execute the
  in-scope interaction inside LASR itself and store hash-bound evidence
  with external-observation provenance (`harness_http_observation`,
  `harness_concurrency_check`, `harness_workflow_check`,
  `harness_replay_matrix`, `harness_ws_observation`,
  `harness_browser_observation`, etc.).
- State mapping: queued = `pending`; claimed is a lease overlay reported
  as `running`; `release_claim` transitions cleanly back to `pending`;
  held/blocked outcomes project to `blocked` with outcome, blockers, and
  structured `leads` preserved; confirmed/rejected outcomes are terminal
  `done`. Held/blocked intents can be reopened by the coordinator with a
  recorded reason; stuck running intents can be forcibly reopened via
  `reopen(..., force=True)`. Terminal outcomes cannot reopen.
- Run scope is frozen in `harness.run_created` as a sorted snapshot plus
  `scope_hash`. Recreating the run with a different scope conflicts.
  Intent scope may only narrow the run scope. Host matching follows RoE
  semantics (`*.example.invalid` matches subdomains, not the apex), path
  entries narrow by prefix (dot segments rejected), and ports are pinned
  strictly (`https://host` pins 443, `http://host` pins 80, bare
  non-loopback hosts allow 80/443, `:port` / `:*` widens explicitly).
- Coverage entries are structured
  `{host, method, path, test_class, status}` and are projected by
  `coverage.analyze_hunt` into the same matrix as native hunt events.
  Both `status` and `coverage` expose LASR-measured metrics
  (`measured_usage`, `measured_coverage`) separately from worker
  self-reported usage and `coverage_delta`.
- Budget usage is self-reported by the subagent, accumulated across
  attempts, and checked against the intent budget on heartbeat/result
  submission, with `remaining_budget` returned in responses and budget
  conflicts.

## Confirmed outcome vs confirmed finding

A worker result with status `confirmed` is an intent outcome / finding
candidate. Its gate: non-empty `evidence_refs` recorded for that intent
and present in the evidence store, a distinct `negative_control_ref`
recorded with kind `negative_control`, and every kind listed in the
intent's `evidence_required`. Workers can submit via `submit_result` or
atomically via `complete_intent` (which pre-validates claim, budget, and
`evidence_required`, stores inline `evidence_items`, submits the result,
and releases the lease in one operation).

A confirmed intent outcome is not yet a confirmed LASR finding. The
coordinator runs `record-finding`, which passes through
`finding_policy.validate_finding_controls` (caller privilege,
`upstream_verified`, no stubbed components, distinct negative control in
the store) and `verifier.IndependentEvidenceVerifier` (verbatim quote,
proof level, provenance). LASR computes `computed_proof_level`
deterministically from EventStore provenance:

- `1` (`self_attested`): worker-uploaded bytes only — holds at the gate.
- `2` (`lasr_single_observation`): one LASR observation without a
  LASR-observed negative control — capped below level 3.
- `3` (`lasr_dual_observation` / `lasr_cross_identity_diff`): both
  evidence and distinct negative control originate from LASR external
  observation tools; upgraded to `lasr_cross_identity_diff` when
  run-salted `auth_fingerprints` or `identity_label` prove distinct
  actors.

## CLI

Every harness command prints exactly one JSON object to stdout, success
and handled errors alike. Exit codes: 0 success, 2 validation,
3 conflict (including idempotency conflict), 4 lease lost/conflict,
5 scope, 1 internal.

```bash
lasr harness create-run --db lasr.db --run-id run-1 \
  --target example.invalid --scope example.invalid,*.example.invalid
# --allow-subdomains also freezes *.host entries derived from each exact host
# entry (www.example.invalid -> *.www.example.invalid) for infra/FE API hosts
# --allow-traversal-tests accepts dot-segment paths (/a/../b, ..%2f) when every
# normalized form stays inside the frozen scope path

lasr harness add-intent --db lasr.db --packet task-packet.json

lasr harness claim --db lasr.db --run-id run-1 --intent-id intent-1 \
  --worker-id worker-1 --idempotency-key claim-intent-1-worker-1
# -> claim_token is returned only here, to the lease holder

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
# LASR performs the bounded HTTP request itself; supports 7 methods, bodies,
# sessions, proxy, retries, and opt-in TLS impersonation

lasr harness record-evidence --db lasr.db --run-id run-1 \
  --intent-id intent-1 --worker-id worker-1 --claim-token <token> \
  --file notes.txt --kind log --media-type text/plain \
  --idempotency-key evidence-intent-1-notes

lasr harness validate-result --db lasr.db --result result-packet.json
# dry-run: schema, leads, evidence_refs, coverage test_class (allowed list
# printed on error) and intent/run scope checks before releasing the lease

lasr harness complete-intent --db lasr.db --result result-packet.json \
  --worker-id worker-1 --claim-token <token> \
  --evidence-items-json '[{"kind":"reproduction","content_text":"repro steps"}]'

lasr harness submit-result --db lasr.db --result result-packet.json \
  --worker-id worker-1 --claim-token <token>

lasr harness release-claim --db lasr.db --run-id run-1 --intent-id intent-1 \
  --worker-id worker-1 --claim-token <token> --reason "handoff"

lasr harness reopen --db lasr.db --run-id run-1 --intent-id intent-2 \
  --reason "coordinator supplied the missing synthetic account" \
  --idempotency-key reopen-intent-2-1 [--force]

lasr harness record-finding --db lasr.db --run-id run-1 \
  --intent-id intent-1 --finding finding.json \
  --idempotency-key finding-intent-1

lasr harness status --db lasr.db --run-id run-1
lasr harness status --db lasr.db --run-id run-1 --summary
# compact view: counts, leads_count, findings_confirmed/held, intent list
lasr harness coverage --db lasr.db --run-id run-1
lasr harness list-runs --db lasr.db
lasr harness get-evidence --db lasr.db --run-id run-1 --evidence-ref sha256:<hex>
lasr harness export-report --db lasr.db --run-id run-1 --format markdown --out report.md
lasr harness export-bundle --db lasr.db --run-id run-1 --out bundle.json
lasr coverage --db lasr.db --run-id run-1 --json
lasr harness mcp --db lasr.db [--toolset core|web|full]
```

Sessions captured in a headed browser profile can be imported without
re-login: `lasr sessions import-cookies <session_id> --run-id <run> \
--db lasr.db --profile <camoufox-profile-dir> --domains example.com \
[--headers-json '{"Authorization":"Bearer ..."}'] [--out state.json]`
reads `cookies.sqlite` read-only and hydrates the harness session jar.
`lasr imap verify --folders "[Gmail]/All Mail" --include-spam ...` adds
non-INBOX folders for relayed verification mail.

Browser challenge handoff: `observe_browser(action='solve', action_args={url, session_id, vendor?})`
clicks a Cloudflare/Turnstile, AWS WAF or DataDome widget, waits for the clearance cookie
and (in the harness) copies those clearance cookies into the harness session named by
`session_id` (per actor) so `observe_http(session_id=...)` stays cleared. Image-grid
puzzles are handled offline by `lasr captcha grid --image challenge.png --prompt "Select all
squares with curtains" [--solver-cmd CMD] [--scores ...] [--threshold 0.5] [--select i,j]`:
it slices the image into row-major tiles and prints tile bboxes, sha256 and click
coordinates (pixel + normalized); `captcha detect` reports a `grid` prompt hint.

Arsenal usage is tracked, not assumed: MCP `payload_lookup`, `compose_payload`,
`exploit_payloads` and `research_knowledge` accept an optional `run_id` (or use
`--bound-run`) and record a `hunt.arsenal_used` event. `plan_next` reports
`payload_arsenal.used` / `tools_used`, counts the `payload_crafting` lane in
`utilization_scorecard`, and lists `scope_gaps` when browser traffic went to a
subdomain of an in-scope host that the frozen scope misses (use
`--allow-subdomains` on the next run). Closing an active-probe intent
(XSS/injection/SSRF/IDOR/...) without any arsenal or knowledge call returns a
non-blocking `arsenal_warning` in the `complete_intent` / `submit_result`
reply. Secret redaction keeps a short-value cutoff: env secrets shorter than
8 chars and runtime secrets shorter than 6 chars are not redacted to avoid
false positives on literals such as `true`.

Host-agent prompts ship with LASR: `lasr skills sync [--existing-only] [--dry-run]
[--json]` installs/refreshes the bundled `lasr-hunter` skill/agent files
(`~/.agents/skills/lasr-hunter/SKILL.md`, `~/.claude/agents/lasr-hunter.md`,
`~/.config/opencode/agent/lasr-hunter.md`, `~/.config/lasr/skills/lasr-harness-driver/SKILL.md`).
`lasr doctor` warns when the installed hunter skill is stale. The offline
payload arsenal (`payload_lookup`, `compose_payload`, `exploit_payloads`,
`research_knowledge`) is present in every MCP toolset; `plan_next` returns a
`payload_arsenal` block with ready `read_calls`.

## HTTP observation

`observe-http` (MCP `observe_http`) is the core external-observation
path. The lease holder specifies the request; LASR performs the HTTP
exchange inside frozen scope and stores the resulting JSON evidence
(request/final URL, method, redacted headers, redacted body preview,
status, response body or base64 body, body hash, truncation flag,
redirect chain, retries used, session metadata, and non-secret
`auth_fingerprints`) linked to the intent with provenance
`harness_http_observation`.

Rules and capabilities, all fail-closed:

- **Full HTTP methods & request bodies**: supports `GET`, `HEAD`, `POST`,
  `PUT`, `PATCH`, `DELETE`, and `OPTIONS`, plus `body` (UTF-8),
  `json_body`, `body_base64`, and `multipart` (`{fields?, files?}`) up to
  256 KiB. Provide at most one body form; sensitive JSON keys are
  redacted in stored previews.
- **Persistent sessions & auto-refresh**: `session_id` activates a
  stateful per-(run, session) cookie jar hydrated automatically from
  named actor profiles persisted via `import_session` (stored in
  `<db>.sessions.<run_id>.json` with mode `0600` outside EventStore).
  Profiles can carry an optional `refresh_spec` so expired/401 sessions
  refresh credentials automatically without storing raw secrets in
  EventStore or chat. Pass `clear_session: true` to reset a jar.
- **TLS/HTTP2 fingerprint impersonation**: pass `tls_impersonate` (or set
  `LASR_HARNESS_TLS_IMPERSONATE`, e.g. `chrome`, `firefox`, `safari`,
  `edge`) to send through optional `curl_cffi`
  (`pip install 'lasr-prototype[fingerprint]'`). Core LASR stays
  stdlib-only and falls back cleanly with `tls_impersonate_fallback`
  when `curl_cffi` is not installed. Scope, `NetworkGuard`, headers,
  cookie jars, and redaction remain enforced identically.
- **Strict URL, scope, and port pinning**: absolute http(s) URLs only;
  userinfo, backslashes, ambiguous hosts, and dot-segment escapes are
  rejected. Every URL and redirect hop must stay inside both frozen run
  scope and intent scope, including scheme and port pinning
  (`https://host` pins 443, `http://host` pins 80, bare non-loopback
  hosts allow 80/443, `:port` / `:*` widens explicitly).
- **Manual redirects**: followed up to 5 hops (`follow_redirects: true`
  by default) only while every hop stays in run and intent scope,
  preserves port, and does not downgrade `https` to `http`. `301`/`302`/
  `303` downgrade mutating methods to `GET` and drop `Content-Type`;
  sensitive headers are stripped on cross-host redirects.
- **NetworkGuard & proxy**: `NetworkGuard` pins connections to validated
  addresses and blocks private/loopback destinations unless the exact
  host is explicitly present in both frozen run scope and intent scope
  (local lab). Optional `proxy_url` / `LASR_HARNESS_PROXY` supports
  `http`, `https`, `socks5`, and `socks5h`.
- **Headers, redaction & auth fingerprints**: caller `User-Agent` is
  preserved; optional operator-pinned headers come from
  `LASR_HARNESS_IDENTIFY_HEADERS` (cannot be overridden by workers);
  `include_lasr_headers: false` omits the default `X-LASR-Observation`
  header when no operator override pins it. Sensitive request/response
  headers and query parameters are stored as `[REDACTED]`, while
  run-salted HMAC `auth_fingerprints` and optional `identity_label`
  cryptographically prove distinct credentials across observations.
  Idempotency identity is an HMAC keyed by the claim token; omitting
  `idempotency_key` auto-generates a fresh key per observation.
- **Retries, caps & post-I/O fencing**: bounded retries on `429`/`503`
  (default 2 for `GET`/`HEAD`/`OPTIONS`, 0 for mutating methods; max 5).
  Timeout is capped at 30 seconds across the full chain; response body is
  capped at 1 MiB and marked `truncated`. The claim lease is fenced again
  after network I/O before evidence is written.

## Transport identity consistency (browser, TLS, proxy, session)

Camoufox is a Firefox engine: its TLS stack is Firefox/NSS and **cannot
be turned into Chrome TLS**. Its behaviour scoring (mouse, typing,
timing) is humanized by LASR's browser actions, but the TLS/JA3 layer
always says "Firefox". Keep one identity consistent per session:

- **Camoufox-origin sessions** (browser login, `sync_session` export):
  replay/fetch from that session must use **Firefox UA +
  `tls_impersonate=firefox`** and the same proxy. LASR records this
  automatically: `sync_session` export stores the browser UA and
  derives the firefox TLS profile into the session profile, and
  `observe_http` with that `session_id` inherits TLS impersonation
  and proxy unless the caller explicitly overrides them.
- **Pure API/fetch sessions** (no browser): Chrome TLS via curl_cffi
  (`tls_impersonate=chrome`) is fine **only** when the request
  User-Agent is also Chrome and the proxy is the same egress.
- **Never mix** a Chrome UA string with Firefox/NSS TLS (or vice
  versa) inside one session: `perform_observation` flags this as
  `transport_mismatch_warning`, and Camoufox sessions record
  `ua_engine_mismatch` when a UA override diverges from the engine.
- Headed captcha mints (v3 scoring, v2/Enterprise checkbox anchors)
  run single-flight behind a process+file lock with a dedicated
  persistent profile; minted tokens are stored in the captcha vault
  bound to their minting context (UA, TLS family, proxy host, cookie
  names, stage). Submit tokens promptly (TTL ~2 min) from the same
  profile/IP context that minted them.

Captcha widget handling branches on detected widget type before any
click: visible checkbox widgets are clicked through the anchor frame
with real mouse movement; invisible/execute widgets skip the anchor
entirely and mint via `execute()` (bridge, headed, or MITM recovery).
Anchor geometry absence is a routing signal, not a failure. Mint
completion waits for the response-field/callback token; only then
may a submit click follow, and a missing token is reported as
`captcha_token_missing` — distinct from submit/POST or validation
errors in later steps. After a successful POST the headed/main
profile storage state can be saved (`captcha-sessions/…-storage.json`)
to resume the session instead of re-registering.

Lab and smoke success proves mechanics only. Real-target hit rates
still depend on the target's bot management (Cloudflare, DataDome,
reCAPTCHA Enterprise risk scoring), egress IP reputation, TLS/session
consistency, and interactive challenges; a correct payload does not
automatically pass bot management. Measure with the WAF diagnostics
(`waf_trigger`, `transport_mismatch_warning`), canary signals, and
per-host pacing state instead of generalizing lab passes to targets.
  Checkbox flows click the anchor (mouse path) and wait for the
  response field/callback; invisible/execute flows never click an
  anchor that does not exist.

Framing-level differentials are exposed on the fetch paths:
`chunked_body=true` sends chunked transfer framing via curl_cffi,
and `tls_impersonate` profile switching negotiates HTTP/2 the way
that browser family does. CL.TE/TE.CL desync remains the raw-socket
smuggling verifier's domain (`exploit_verify` mode `smuggling`), not
a generic request option. Raw-protocol SSRF probes (`dict://`,
`gopher://`) are lab-gated behind `allow_raw_protocols` and are
never sent by default.

## MCP server (58 tools & `--toolset` profiles)

`lasr harness mcp --db lasr.db [--toolset core|web|full]` serves
newline-delimited JSON-RPC 2.0 over stdio with no external dependencies.
It is a thin wrapper over the same `HarnessAdapter` as the CLI:
`initialize`, `ping`, `tools/list`, and `tools/call` across **35 MCP
tools** (filterable via `--toolset` or `LASR_HARNESS_TOOLSET`):

- `--toolset core`: minimal run/intent/lease/evidence/observation/status/
  report surface for hosts with tight tool-schema budgets.
- `--toolset web`: `core` plus web/API verification, replay, auth,
  GraphQL, cache, concurrency, workflow, OOB, WebSocket, browser, and
  PoC packaging tools.
- `--toolset full` (default): exposes all 35 MCP tools including
  multi-host campaign orchestration and local-first knowledge research.

### Full 35-tool inventory

| Category | Tools |
|---|---|
| Coordinator (5, require `coordinator_token`) | `create_run`, `add_intent`, `reopen` (`force=True` supported), `record_finding`, `create_campaign` |
| Worker core & lifecycle (7) | `claim`, `heartbeat`, `record_evidence`, `observe_http`, `submit_result`, `release_claim`, `complete_intent` |
| Projections, evidence & export (7) | `status`, `coverage`, `list_runs`, `get_evidence`, `export_report` (`markdown\|json\|sarif`), `export_bundle`, `campaign_status` |
| Knowledge & surface intelligence (3) | `research_knowledge`, `surface_diff`, `track_marker` |
| Phase 4 & 5 verification, replay, protocol & packaging (13) | `import_session`, `replay_matrix`, `diff_evidence`, `race_check` (`http11` / `h2`), `verify_workflow`, `auth_audit`, `audit_graphql`, `audit_cache`, `observe_websocket`, `oob_issue`, `oob_poll`, `observe_browser`, `export_poc` |

Tool errors return `isError: true` with the same error classes as the CLI
(`validation`, `conflict`, `lease_lost`, `scope`, `coordinator_auth`).
Claim tokens are returned only by `claim` to its caller; status,
coverage, reports, and bundles never contain them.

The driver skill for external hosts lives at
`skills/lasr-harness-driver/SKILL.md` in this repo.

### Phase 4 & 5 verification engines

All active verification tools execute inside LASR's frozen scope,
`NetworkGuard` DNS pinning, redaction, and EventStore evidence pipeline:

- **Traffic/session ingest & replay (`import_session`, `replay_matrix`,
  `diff_evidence`)**: import Playwright `storageState`, HAR 1.2, Burp
  Suite XML (DTD/XXE-blocked), and cURL commands; harvest UUID/prefixed/
  numeric object IDs; replay requests across named actors + `stripped_anon`
  + `method_overrides` while `differential_oracle` filters dynamic noise,
  soft-200 errors, and SPA fallback shells.
- **Concurrency & workflows (`race_check`, `verify_workflow`)**:
  synchronized HTTP/1.1 last-byte barrier (`protocol="http11"`) and
  HTTP/2 single-packet multiplexed bursts (`protocol="h2"`, 2..20
  requests); multi-step state-machine execution with `normal`,
  `skip_step`, `replay_step`, `reorder_steps`, and `cross_actor_step`
  mutations plus deterministic invariant checks.
- **Auth, GraphQL & cache auditing (`auth_audit`, `audit_graphql`,
  `audit_cache`)**: JWT header/claim checks, OAuth2/OIDC authorize URL
  checks, cookie flag checks, CSRF entropy/uniqueness checks, live
  in-scope CORS credential reflection; benign GraphQL checks
  (introspection, field suggestions, array batching, aliases, GET
  queries); shared-cache header analysis and cache-busted forwarding-
  header reflection/persistence checks.
- **Protocol, OOB, browser & tracking (`observe_websocket`, `oob_issue`,
  `oob_poll`, `observe_browser`, `surface_diff`, `track_marker`)**:
  RFC 6455 `ws://`/`wss://` handshakes and bounded frame exchange;
  EventStore-tracked OOB callback tokens and correlation; scope-checked
  Camoufox `BrowserTool` actions (`goto`, `text`, `links`, `forms`,
  `eval`, `screenshot`, `network`, `xss_probe`, `xss_postmessage_probe`);
  surface snapshot diffs; benign `lasrmk_<hex>` second-order marker
  tracking.
- **Campaigns, research & triager PoC packaging (`create_campaign`,
  `campaign_status`, `research_knowledge`, `export_poc`)**: ROI-ranked
  multi-host launch grouping and worker templates; local-first search
  over bundled 287-item packs with optional SSRF-safe online lookup;
  sanitized dual-actor `curl`, stdlib Python replay scripts, differential
  summaries, Triage Gate verdicts, and CVSS 3.1 validation.

### Packet schemas

Task packet (`schema_version: "0.1.0"`): `run_id`, `intent_id`,
`idempotency_key`, `target`, `scope`, `objective`, `constraints`,
`budget {tool_calls, minutes, tokens}`, `evidence_required`,
`lease_seconds`, optional `context_refs`.

Result packet: `schema_version`, `run_id`, `intent_id`,
`idempotency_key`, `status` (`confirmed|held|rejected|blocked`),
`summary`, `evidence_refs`, `negative_control_ref`, structured
`coverage_delta`, `blockers` (required for `held`/`blocked`), optional
structured `leads` (preserved across all statuses), `next_intent`,
`usage`. Evidence refs accept `sha256:<hex>` or bare `<hex>` and
normalize to the prefixed form.

Finding JSON: `finding_id`, `title`, `severity`, `description`,
`verification_method`, `evidence_ref`, `evidence_quote`, `proof_level`,
`caller_privilege`, `upstream_verified`, `stubbed_components`,
`negative_control_ref`.

## Hosts

The MCP server is plain stdio JSON-RPC 2.0 with no external
dependencies, so any MCP host can drive it. The host agent's model is the
brain: LASR does not call an LLM in harness mode and needs no
`LASR_LLM_*` configuration. Pack templates live in the repository:

| Host | Config file | Template | Install helper |
|---|---|---|---|
| OpenCode | `~/.config/opencode/opencode.json` (`mcp.lasr`) | `opencode/opencode.json` | `opencode/README.md` |
| Claude Code | `.mcp.json` or `~/.claude.json` (`mcpServers.lasr`) | `claude_code/.mcp.json` | `claude_code/README.md` |
| Antigravity | `~/.gemini/config/mcp_config.json` (`mcpServers.lasr`) | `antigravity/mcp_config.json` | `antigravity/README.md` |
| Any other host | host's `mcpServers` entry with `command`/`args` | — | use `python3 -m lasr harness mcp --db <db>` |

Example entries:

```json
// Claude Code (.mcp.json)
{"mcpServers": {"lasr": {"type": "stdio", "command": "lasr",
  "args": ["harness", "mcp", "--db", "lasr.db", "--toolset", "full"]}}}
```

```json
// Antigravity (~/.gemini/config/mcp_config.json)
{"mcpServers": {"lasr": {"command": "lasr",
  "args": ["harness", "mcp", "--db", "lasr.db", "--toolset", "full"], "disabled": false}}}
```

```json
// OpenCode (~/.config/opencode/opencode.json)
{"mcp": {"lasr": {"type": "local",
  "command": ["lasr", "harness", "mcp", "--db", "lasr.db", "--toolset", "full"]}}}
```

### Coordinator token and allowed scopes

On startup the MCP server writes a random coordinator token to
`<db>.coordinator_token` (mode 600). Coordinator tools (`create_run`,
`add_intent`, `reopen`, `record_finding`, `create_campaign`) require it
as the `coordinator_token` argument; worker tools never take it. Setting
`LASR_HARNESS_ALLOWED_SCOPES="example.com,*.example.com"` in the server
environment restricts `create_run` and `create_campaign` scopes to the
operator-allowed entries.

### Binding a server to one run/intent/worker

For worker subagents, start a dedicated server bound to the ids that
worker may touch (optionally narrowed to `--toolset web` or `core`):

```bash
lasr harness mcp --db lasr.db --toolset web --bound-run <run-id> \
  [--bound-intent <intent-id>] [--bound-worker <worker-id>]
```

The same bindings can be set with `LASR_HARNESS_BOUND_RUN`,
`LASR_HARNESS_BOUND_INTENT`, `LASR_HARNESS_BOUND_WORKER`, and
`LASR_HARNESS_TOOLSET`. Tool calls outside the binding are rejected with
error `scope`; coordinator tools still require the coordinator token,
which a worker server does not need to expose.

Target-derived MCP outputs (`_untrusted: true`, including `observe_http`,
`get_evidence`, `replay_matrix`, `observe_browser`, `oob_poll`,
`track_marker`, `research_knowledge`, `audit_graphql`, `audit_cache`,
and live `auth_audit` CORS results) are returned in the MCP `content`
text channel inside a fresh nonce frame
(`[untrusted tool result: nonce=... tool=harness_<name>]`);
`structuredContent` carries the same payload with `_untrusted: true`.

### Protocol notes

- `initialize` returns `capabilities: {"tools": {}}`, `serverInfo`
  (including build version, git commit, start time, and PID) and
  `instructions`, and echoes the client's `protocolVersion` (default
  `2024-11-05`), so hosts negotiating `2024-11-05`, `2025-03-26` or
  `2025-06-18` all work.
- `tools/list`, `tools/call`, `ping`, and `logging/setLevel` are
  implemented; `resources/list`, `resources/templates/list`, and
  `prompts/list` return empty collections and all notifications are
  ignored.
- Tool errors are returned as MCP `isError: true` results with a stable
  `{ok: false, error, message}` payload; malformed JSON-RPC lines return
  JSON-RPC errors and never kill the server.
- `python3 -m lasr.harness_mcp --db <db> [--toolset core|web|full]`
  works as an alternative to `lasr harness mcp --db <db>`.

## Consuming other MCP servers

The reverse direction is also supported: an operator can register external
MCP servers in `LASR_MCP_SERVERS` (JSON) and the hunt agent can list and call
their tools with `mcp_list_tools` / `mcp_call` (see
`src/lasr/mcp_client.py` and `src/lasr/tools_mcp.py`). Model output can never
define a server or its command. The CLI equivalent is
`lasr mcp-client --server <name> [--tool <name> --args '{...}']`.

## Limits not yet proven

- No real-time budget enforcement or stuck brake inside external host
  loops; worker-reported usage is checked at heartbeat/result time
  alongside LASR's `measured_usage` counters, and coordinators can
  recover stuck leases with `reopen(..., force=True)`.
- Claim replay after lease expiry cannot return the original fencing
  token (tokens are never written to events).
- Projection rebuild scans the event log per operation; fine at current
  scale, not yet indexed for very large stores.
- Worker-uploaded evidence alone cannot confirm a finding; that is
  intentional. Use `observe_http` or the Phase 4/5 verification engines
  for external-observation provenance.
- Optional extras (`curl_cffi` for `tls_impersonate` and `camoufox` for
  `observe_browser`) are not bundled in stdlib core and degrade with
  explicit fallback/unavailable responses when absent.
- `oob_poll` requires an operator-configured `LASR_OOB_BASE` / `oob_base`
  callback collector or supplied feed text/evidence.
