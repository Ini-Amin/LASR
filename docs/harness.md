# LASR harness (external agent hosts)

The harness lets an external host agent (for example Muse with subagents)
drive LASR state without LASR duplicating the host loop. The host is the
brain; LASR owns durable run/intent state, immutable scope, claim leases,
evidence linkage, budget accounting, and the finding gate.

## Design mapping

- State is event-sourced in the existing `EventStore`
  (`harness.run_created`, `harness.intent_created`,
  `harness.intent_claimed`, `harness.intent_heartbeat`,
  `harness.evidence_recorded`, `harness.intent_result`,
  `harness.intent_reopened`, plus `hunt.finding`). Status is a projection
  rebuilt from events; there is no harness database.
- Claim leases use `MutationLeaseManager` with resource
  `harness:{run_id}:{intent_id}`. The fencing token is returned only to
  the lease holder. Heartbeat, evidence recording, and result submission
  call `assert_held`; a worker whose lease expired or was taken over is
  rejected.
- Idempotency uses `EventStore.append` keys derived explicitly:
  `harness:run:{run_id}`, `harness:intent:{run_id}:{intent_id}`,
  `harness:claim:{caller_key}`, `harness:heartbeat:{caller_key}`,
  `harness:evidence:{caller_key}`,
  `harness:result:{packet_idempotency_key}`,
  `harness:reopen:{caller_key}`, `harness:finding:{caller_key}`.
  Identity payloads are deterministic: no timestamps, lease tokens, or
  changing usage. Reusing a key with a different payload raises
  `IdempotencyConflict`. A claim replay returns the live fencing token
  only while that lease is still held by the same worker; after expiry it
  returns `claim_token: null, lease_active: false`.
- Evidence uses `EventStore.put_evidence` / `get_evidence`. Worker-
  supplied bytes carry honest provenance `harness_worker_evidence` and
  are agent-controlled artifacts: hash-bound and linked to the intent,
  but not an external observation for the independent verifier.
  `observe-http` is the external-observation path: LASR itself performs
  the bounded GET/HEAD, so its evidence carries provenance
  `harness_http_observation`.
- State mapping: queued = `pending`; claimed is a lease overlay reported
  as `running`; held/blocked outcomes project to `blocked` with the
  outcome and blockers preserved; confirmed/rejected outcomes are
  terminal `done`. Held/blocked intents can be reopened by the
  coordinator with a recorded reason; terminal outcomes cannot.
- Run scope is frozen in `harness.run_created` as a sorted snapshot plus
  `scope_hash`. Recreating the run with a different scope conflicts.
  Intent scope may only narrow the run scope. Host matching follows RoE
  semantics (`*.example.invalid` matches subdomains, not the apex) and
  path entries narrow by prefix; dot segments are rejected.
- Coverage entries are structured
  `{host, method, path, test_class, status}` and are projected by
  `coverage.analyze_hunt` into the same matrix as native hunt events, so
  `lasr coverage --db <db> --run-id <run> --json` and harness status agree
  on the recorded coverage.
- Budget usage is self-reported by the subagent, accumulated across
  attempts, and a heartbeat/result that would exceed the intent budget is
  rejected. This is accounting at report time, not real-time hard
  enforcement inside the host loop.

## Confirmed outcome vs confirmed finding

A worker result with status `confirmed` is an intent outcome / finding
candidate. Its gate: non-empty `evidence_refs` recorded for that intent
and present in the evidence store, plus a different
`negative_control_ref` recorded with kind `negative_control`.

That is not a confirmed LASR finding. The coordinator runs the separate
`record-finding` step, which passes through
`finding_policy.validate_finding_controls` (caller privilege,
`upstream_verified`, no stubbed components, distinct negative control in
the store) and `verifier.IndependentEvidenceVerifier` (verbatim quote,
proof level, provenance). Findings that fail either gate are recorded
held with reasons. In particular, evidence uploaded by the worker alone
will hold, because its provenance is agent-controlled; confirmation
needs external-observation evidence such as `observe-http`, plus a
distinct negative control and valid finding controls.

## CLI

Every harness command prints exactly one JSON object to stdout, success
and handled errors alike. Exit codes: 0 success, 2 validation,
3 conflict (including idempotency conflict), 4 lease lost/conflict,
5 scope, 1 internal.

```bash
lasr harness create-run --db lasr.db --run-id run-1 \
  --target example.invalid --scope example.invalid,*.example.invalid

lasr harness add-intent --db lasr.db --packet task-packet.json

lasr harness claim --db lasr.db --run-id run-1 --intent-id intent-1 \
  --worker-id worker-1 --idempotency-key claim-intent-1-worker-1
# -> claim_token is returned only here, to the lease holder

lasr harness heartbeat --db lasr.db --run-id run-1 --intent-id intent-1 \
  --worker-id worker-1 --claim-token <token> \
  --idempotency-key heartbeat-intent-1-1 \
  --usage-json '{"tool_calls":2,"minutes":1,"tokens":100}' \
  --coverage-json '[{"host":"api.example.invalid","method":"GET","path":"/objects/1","test_class":"access_control","status":"tested"}]'

lasr harness record-evidence --db lasr.db --run-id run-1 \
  --intent-id intent-1 --worker-id worker-1 --claim-token <token> \
  --file response.txt --kind response --media-type text/plain \
  --idempotency-key evidence-intent-1-response

lasr harness observe-http --db lasr.db --run-id run-1 \
  --intent-id intent-1 --worker-id worker-1 --claim-token <token> \
  --url https://api.example.invalid/objects/1 --kind response \
  --idempotency-key observe-intent-1-response
# LASR performs the GET/HEAD itself; see observation rules below

lasr harness submit-result --db lasr.db --result result-packet.json \
  --worker-id worker-1 --claim-token <token>

lasr harness reopen --db lasr.db --run-id run-1 --intent-id intent-2 \
  --reason "coordinator supplied the missing synthetic account" \
  --idempotency-key reopen-intent-2-1

lasr harness record-finding --db lasr.db --run-id run-1 \
  --intent-id intent-1 --finding finding.json \
  --idempotency-key finding-intent-1

lasr harness status --db lasr.db --run-id run-1
lasr harness coverage --db lasr.db --run-id run-1
lasr coverage --db lasr.db --run-id run-1 --json
lasr harness mcp --db lasr.db
```

## HTTP observation

`observe-http` (MCP `observe_http`) is the honest external-observation
path. The lease holder names a URL; LASR performs the request and stores
the resulting JSON evidence (request/final URL, redacted headers, status,
body or base64 body, body hash, truncation flag, redirect chain) linked
to the intent with provenance `harness_http_observation`.

Rules, all fail-closed:

- GET/HEAD only; absolute http(s) URL; userinfo, backslashes, ambiguous
  hosts, and dot-segment path escapes are rejected by the strict URL
  policy and scope normalization.
- The URL must be inside both the frozen run scope and the narrower
  intent scope: scheme when pinned, host pattern, port when pinned, and
  path prefix for every normalized path form.
- Redirects are followed manually for at most 5 hops. Every hop is
  rechecked against run and intent scope; a hop that changes port or
  downgrades https to http is rejected. Sensitive headers are stripped
  on cross-host redirects.
- The existing `NetworkGuard` pins connections to validated addresses
  and blocks private destinations. Private/loopback is allowed only
  when the exact host is explicitly present in both frozen run scope
  and intent scope (local lab). A public hostname resolving to a
  private address stays blocked.
- Identification headers are forced by LASR and cannot be overridden by
  the worker. Sensitive request/response header values and sensitive
  query values are redacted from stored evidence and events; the
  idempotency identity is an HMAC keyed by the claim token, so secret
  header values are not stored raw or as a plain hash.
- Timeout is capped at 30 seconds across the whole redirect chain;
  response body is capped at 1 MiB and marked `truncated` when capped.
  The lease is fenced again after network I/O before evidence is
  written, so a worker that lost its lease mid-request cannot write.

## MCP server

`lasr harness mcp --db lasr.db` serves newline-delimited JSON-RPC 2.0
over stdio with no external dependencies. It is a thin wrapper over the
same `HarnessAdapter` as the CLI: `initialize`, `ping`, `tools/list`,
and `tools/call` for `create_run`, `add_intent`, `claim`, `heartbeat`,
`record_evidence`, `observe_http`, `submit_result`, `reopen`,
`record_finding`, `status`, and `coverage`. Tool errors return
`isError: true` with the same error classes as the CLI (`validation`,
`conflict`, `lease_lost`, `scope`). Claim tokens are returned only by
the `claim` tool to its caller; status and coverage never contain them.

The driver skill for Muse and other hosts lives at
`skills/lasr-harness-driver/SKILL.md` in this repo.

Task packet (schema_version `0.1.0`): `run_id`, `intent_id`,
`idempotency_key`, `target`, `scope`, `objective`, `constraints`,
`budget {tool_calls, minutes, tokens}`, `evidence_required`,
`lease_seconds`, optional `context_refs`.

Result packet: `run_id`, `intent_id`, `idempotency_key`,
`status` (`confirmed|held|rejected|blocked`), `summary`,
`evidence_refs`, `negative_control_ref`, structured `coverage_delta`,
`blockers` (required for held/blocked), `next_intent`, `usage`.
Evidence refs accept `sha256:<hex>` or bare `<hex>` and normalize to the
prefixed form.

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
  "args": ["harness", "mcp", "--db", "lasr.db"]}}}
```

```json
// Antigravity (~/.gemini/config/mcp_config.json)
{"mcpServers": {"lasr": {"command": "lasr",
  "args": ["harness", "mcp", "--db", "lasr.db"], "disabled": false}}}
```

```json
// OpenCode (~/.config/opencode/opencode.json)
{"mcp": {"lasr": {"type": "local",
  "command": ["lasr", "harness", "mcp", "--db", "lasr.db"]}}}
```

### Coordinator token and allowed scopes

On startup the MCP server writes a random coordinator token to
`<db>.coordinator_token` (mode 600). Coordinator tools (`create_run`,
`add_intent`, `reopen`, `record_finding`) require it as the
`coordinator_token` argument; worker tools never take it. Setting
`LASR_HARNESS_ALLOWED_SCOPES="example.com,*.example.com"` in the server
environment restricts `create_run` scopes to the operator-allowed entries.

### Binding a server to one run/intent/worker

For worker subagents, start a dedicated server bound to the ids that worker
may touch:

```bash
lasr harness mcp --db lasr.db --bound-run <run-id> \
  [--bound-intent <intent-id>] [--bound-worker <worker-id>]
```

The same bindings can be set with `LASR_HARNESS_BOUND_RUN`,
`LASR_HARNESS_BOUND_INTENT` and `LASR_HARNESS_BOUND_WORKER`. Tool calls
outside the binding are rejected with error `scope`; coordinator tools still
require the coordinator token, which a worker server does not need to expose.

`observe_http` target content is returned in the MCP `content` text channel
inside a nonce frame (`[untrusted tool result: nonce=... tool=harness_observe_http]`);
`structuredContent` carries the same payload with `_untrusted: true` and a
`_trust_note`.

### Protocol notes

- `initialize` returns `capabilities: {"tools": {}}`, `serverInfo` and
  `instructions`, and echoes the client's `protocolVersion` (default
  `2024-11-05`), so hosts negotiating `2024-11-05`, `2025-03-26` or
  `2025-06-18` all work.
- `tools/list`, `tools/call`, `ping` are implemented; `resources/list`,
  `resources/templates/list`, `prompts/list` return empty collections and
  all notifications are ignored, so hosts that probe them stay happy.
- Tool errors are returned as MCP `isError: true` results with a stable
  `{ok: false, error, message}` payload; malformed JSON-RPC lines return
  JSON-RPC errors and never kill the server.
- `python3 -m lasr.harness_mcp --db <db>` works as an alternative to
  `lasr harness mcp --db <db>`.

## Consuming other MCP servers

The reverse direction is also supported: an operator can register external
MCP servers in `LASR_MCP_SERVERS` (JSON) and the hunt agent can list and call
their tools with `mcp_list_tools` / `mcp_call` (see
`src/lasr/mcp_client.py` and `src/lasr/tools_mcp.py`). Model output can never
define a server or its command. The CLI equivalent is
`lasr mcp-client --server <name> [--tool <name> --args '{...}']`.

## Limits not yet proven

- No real-time budget enforcement or stuck brake inside the host loop;
  usage is self-reported and checked at heartbeat/result time.
- Claim replay after lease expiry cannot return the original fencing
  token (tokens are never written to events).
- Projection rebuild scans the event log per operation; fine at current
  scale, not yet indexed for very large stores.
- Worker-uploaded evidence alone cannot confirm a finding; that is
  intentional. Use `observe-http` for external-observation evidence.
- Observation is GET/HEAD only. Authenticated state-changing flows,
  browser observations, and identity-vault header injection are not part
  of this surface yet.
- Knowledge retrieval/utilization is not represented in harness packets
  or status yet.
