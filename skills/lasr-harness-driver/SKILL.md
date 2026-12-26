---
name: lasr-harness-driver
description: Drive LASR from Muse or another external agent host with coordinator and subagent workers, frozen scope, claim leases, evidence, HTTP observation, coverage, budget, MCP, and the coordinator finding gate. Use when running a LASR harness hunt, delegating intents to subagents, recording evidence, or verifying a finding candidate.
---

# LASR Harness Driver

LASR is the durable state and gate. The host agent is the brain and loop.
Do not rebuild planner, scope, evidence, coverage, budget, or verifier
state in chat. Every state change goes through the LASR harness CLI or
the MCP server over the same service.

## Roles

- Coordinator: creates the run, freezes scope, writes intents, spawns
  workers, reads status/coverage, reopens blocked intents, and runs the
  finding gate. The coordinator does not claim worker intents.
- Worker subagent: claims exactly one intent, works only inside that
  intent scope, heartbeats, records evidence, and submits one result.
- LASR: owns run/intent events, claim leases and fencing tokens,
  idempotency, evidence provenance, coverage projection, budget
  accounting, scope checks, HTTP observation, and finding verification.

## Surfaces

CLI, one JSON object per command:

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
  --coverage-json '[{"host":"api.example.invalid","method":"GET","path":"/objects/1","test_class":"access_control","status":"tested"}]'
lasr harness observe-http --db lasr.db --run-id run-1 \
  --intent-id intent-1 --worker-id worker-1 --claim-token <token> \
  --url https://api.example.invalid/objects/1 --kind response \
  --idempotency-key observe-intent-1-response
lasr harness record-evidence --db lasr.db --run-id run-1 \
  --intent-id intent-1 --worker-id worker-1 --claim-token <token> \
  --file response.txt --kind response --media-type text/plain \
  --idempotency-key evidence-intent-1-response
lasr harness submit-result --db lasr.db --result result-packet.json \
  --worker-id worker-1 --claim-token <token>
lasr harness reopen --db lasr.db --run-id run-1 --intent-id intent-2 \
  --reason "coordinator supplied the missing test account" \
  --idempotency-key reopen-intent-2-1
lasr harness record-finding --db lasr.db --run-id run-1 \
  --intent-id intent-1 --finding finding.json \
  --idempotency-key finding-intent-1
lasr harness status --db lasr.db --run-id run-1
lasr harness coverage --db lasr.db --run-id run-1
```

MCP stdio JSON-RPC, same service and gates:

```bash
lasr harness mcp --db lasr.db
```

Tools: `create_run`, `add_intent`, `claim`, `heartbeat`,
`record_evidence`, `observe_http`, `submit_result`, `reopen`,
`record_finding`, `status`, `coverage`. Prefer MCP when the host has an
MCP client; otherwise use CLI JSON. Never mix a second state store.

## Coordinator workflow

1. Confirm authorization and exact scope before creating the run. Scope
   is frozen at `create-run`; recreating the run with wider scope
   conflicts. Wildcards match subdomains, not the apex. Path entries
   narrow by prefix. Pin scheme and port in scope when they matter, for
   example `https://api.example.invalid:443/objects` or a local lab
   `127.0.0.1:8765/objects`.
2. Split work into intents that one worker can finish inside budget.
   Each task packet has `schema_version: "0.1.0"`, `run_id`,
   `intent_id`, `idempotency_key`, `target`, `scope`, `objective`,
   `constraints`, `budget {tool_calls, minutes, tokens}`,
   `evidence_required`, and `lease_seconds` (30 to 86400). Intent scope
   may only narrow run scope.
3. Spawn workers in parallel only for independent intents. Give each
   worker its run ID, intent ID, worker ID, database or MCP endpoint,
   and the packet. Tell it not to touch other intents and not to run
   `record-finding`.
4. Read `status` and `coverage` from LASR, not from worker narrative.
   Reopen held/blocked intents only with a recorded reason that removes
   the blocker. Terminal confirmed/rejected intents cannot reopen.
5. For a confirmed candidate, run `record-finding` as coordinator.
   Worker `confirmed` is only an intent outcome. A LASR finding is
   confirmed only after finding controls and independent evidence
   verification pass.

## Worker workflow

1. Claim the assigned intent once with a stable idempotency key. Keep
   the claim token private: never put it in chat, reports, packets,
   evidence, or status summaries. A replay returns the live token only
   while the same worker still holds the lease.
2. Work only inside the packet scope and constraints. Heartbeat before
   lease expiry and whenever reporting usage or coverage. Usage is
   cumulative per attempt; exceeding tool calls, minutes, or tokens is
   rejected at heartbeat/result time.
3. Prefer `observe-http` / MCP `observe_http` for HTTP evidence. LASR
   performs the GET/HEAD itself, checks frozen run scope and intent
   scope on the first URL and every redirect, blocks userinfo and
   non-http(s) schemes, applies the network guard, sends identification
   headers, caps timeout and response bytes, and stores hash-bound
   evidence with `harness_http_observation` provenance.
4. Use `record-evidence` only for worker-produced artifacts such as
   notes, local fixture output, or screenshots. Its provenance is
   `harness_worker_evidence`, agent-controlled by design. It can support
   a candidate outcome, but alone it cannot confirm a finding.
5. A confirmed candidate needs non-empty evidence refs recorded for the
   intent plus a different `negative_control_ref` recorded with kind
   `negative_control`. The negative control must be the baseline that
   should fail or stay denied, observed the same way when possible.
6. Submit exactly one result packet: `schema_version`, `run_id`,
   `intent_id`, `idempotency_key`, `status`
   (`confirmed|held|rejected|blocked`), `summary`, `evidence_refs`,
   `negative_control_ref`, structured `coverage_delta`, `blockers`
   (required for held/blocked), `next_intent`, and `usage`. Coverage
   entries are `{host, method, path, test_class, status}` and must be
   inside intent scope.
7. If blocked, say the exact blocker and what unblocks it. Do not claim
   confirmed or rejected when the fixture, account, or target behavior
   was not actually observed.

## Evidence and finding gate

- Evidence refs are `sha256:<hex>` and must already be linked to the
  intent. Do not invent refs or quote text that is not verbatim in the
  stored evidence.
- Finding JSON needs `finding_id`, `title`, `severity`, `description`,
  `verification_method`, `evidence_ref`, verbatim `evidence_quote`,
  `proof_level` at least 3, unprivileged `caller_privilege`,
  `upstream_verified: true`, empty `stubbed_components`, and a distinct
  `negative_control_ref`.
- Worker-uploaded evidence alone holds at the gate. Confirmation needs
  external-observation evidence, normally `observe_http`, plus valid
  controls and a distinct negative control.
- Sensitive request headers may be sent through `observe_http`, but
  LASR redacts sensitive header and query values from stored evidence
  and events. Still never paste secrets into packets or chat.

## Scope and network safety

- Private and loopback destinations are allowed only when the exact
  host is explicitly present in both frozen run scope and intent scope,
  for a local lab. A public hostname resolving to a private address is
  blocked by the network guard.
- Redirects are followed manually, at most 5 hops, only while every hop
  stays in run and intent scope, does not change port, and does not
  downgrade https to http. Sensitive headers are stripped on cross-host
  redirects.
- Observation is GET/HEAD only, timeout at most 30 seconds, response
  body capped at 1 MiB and marked truncated when capped.
- Scope denial is a stop signal for that URL, not a prompt to try a
  synonym, alternate host, or direct socket.

## Honest limits

- Budget is self-reported accounting checked at heartbeat/result time,
  not real-time enforcement inside the host loop. There is no stuck
  brake inside Muse yet; the coordinator must watch status and stop
  workers that loop.
- Knowledge retrieval and utilization are not represented in harness
  packets or status yet. Do not claim knowledge was used unless the
  host recorded it elsewhere.
- Projection rebuild scans the event log per operation. Fine at current
  scale, not yet indexed for very large stores.
- Claim tokens are never written to events or status. After lease
  expiry, an old worker is fenced out and must not write evidence or
  results for the takeover attempt.
