# LASR

**Lean Autonomous Security Researcher**

*Event-sourced evidence. Graph-based context. Reproducible review.*

[Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Claim-to-Evidence Matrix](docs/claim-to-evidence-matrix.md) · [Discriminator](docs/reviews/quality-gate.md) · [Threat model](docs/threat-model.md) · [Tests](https://github.com/Ini-Amin/LASR/actions)

---

LASR is a Python research-runtime prototype centered on immutable evidence, rebuildable graph projections, bounded context, and auditable results. It now also ships a lean autonomous hunt engine (`lasr hunt`): a planner/worker team (or single-agent loop) with HTTP, shell, and Camoufox browser tools, an explicit host scope allowlist, operator identification on every request, and every call recorded into the same append-only evidence store. The older local read-only capabilities remain available.

## 01 / Current release

| Version | Runtime | Delivery |
|---|---|---|
| 0.7.0 prototype | Python 3.11+ · SQLite | P0–P8 shipped + v0.7.0 harness & verification engines (59 MCP tools across 6 toolsets incl. closed-loop `plan_next` & Git-backed `memory` with SQLite FTS5 BM25, 1,015 verified pack items across 13 packs); P8 initial GHSA integration with later families partial |

| Phase | Status | Focus |
|---|---|---|
| P0 — Runtime foundation | **SHIPPED** | Event history, evidence, graph projection |
| P1 — Context quality | **SHIPPED** | Runtime ContextCompiler state selection, extractive history digests, BM25 retrieval, selectable exact tokenizers (default stays char/4-approx) |
| P2 — Graph intelligence | **SHIPPED** | Typed projections, Git revision adapter, Python CodeGraph (multi-language lexical frontends added later) |
| P3 — Runtime reliability | **SHIPPED** | Snapshots, usage accounting, manifests |
| P4 — Authorized capabilities | **SHIPPED** | Read-only local capabilities, scope checks, audit |
| P5 — Target Trust & Deception Intelligence | **SHIPPED** | TTDA engine, offline fingerprint pack, deterministic policy guard and synthetic benchmark; guard attached automatically by default (disable with `--no-ttda` or `LASR_TTDA=0`) |
| P6 — Advanced Code & Context Intelligence | **SHIPPED** | Lexical multi-language CodeGraph frontends, incremental invalidation, CodeGraph and state-graph context retrieval, provenance-preserving compaction, synthetic offline context benchmark; partial items documented in `docs/reviews/p6-discriminator-review.md` |
| P7 — Autonomous Research Runtime | **SHIPPED** | Hunt engine v2 (`lasr hunt`, planner/worker team + Camoufox browser tool, resumable sessions), capability registry (team and single mode), cost-aware TaskDAG, per-intent/engagement budgets, approval gates, disposable workspaces, verified-finding report drafts, and acceptance tests; partial items documented in `docs/reviews/p7-discriminator-review.md` |
| P8 — Sec-ACE Integration & Evaluation | **SHIPPED** | Pinned GHSA adapter (`LasrGhsaAgent`), external config and official two-task smoke plus grading, offline `lasr sec-ace surface`/`report`; Defense/CTF/Exploit, baseline comparison and ablations remain partial, and no full leaderboard score is claimed; see `docs/reviews/p8-discriminator-review.md` |

PLANNED includes partial implementation. A green CI run is not a phase release.

## 02 / Available now

| Layer | What exists |
|---|---|
| Evidence | Append-only event history, SHA-256 blobs, snapshots, inert previews |
| Graph | Rebuildable typed projections, read-only Git snapshots, Python syntax indexing plus optional Tree-sitter lexical frontends for JavaScript/TypeScript, Go, Rust, Java, C/C++ and Ruby |
| Context | BM25, RRF, optional embeddings, dependency-aware context selection and provenance |
| Controls | Explicit scope, loopback-only GET/HEAD lab gateway, request limits, kill switch, never-list, POSIX sandbox limits, optional bubblewrap OS sandbox, loopback traffic-recording proxy |
| Hunt engine | `lasr hunt`: planner/worker team mode (default) or single loop, OpenAI-compatible LLM with per-role model routing, http/shell/file/Camoufox browser tools, host allowlist scope, identification header, shared budgets, USD usage ledger, disk budgets, provider concurrency and fallback circuit breaker, settlement turn, findings held until verified, done_empty write-back gate, skill playbooks and specialists, bundled offline skill/knowledge packs (`search_packs`, `read_pack`, `lasr packs`), pinned source index with hash-verified `fetch_source`, operator identity jars and cross-identity diff, operator policy gate, auth/WAF canary, program-aware polite pacing with Retry-After/backoff and block circuit breaker, rabbit-hole cap, bounded HTTP burst, out-of-band interaction correlator, trace search, semantic finding dedup, typed delivery contract, proof levels, adversarial reviewer, never-list and recording proxy |
| Reporting | Explicit finalization redaction, auto OWASP/CWE/WSTG + CVSS 3.1 taxonomy enrichment, private POSIX JSON/SARIF/HAR 1.2 export, triager-ready PoC packaging (`lasr poc-package`), output-digest inspection |
| Verification & harness | 59-tool stdio MCP harness (incl. offline payload crafting `payload_lookup`/`compose_payload`/`exploit_payloads` in every toolset) (`lasr harness mcp --toolset core\|recon\|authz\|browser\|web\|full`), global `~/.lasr/KILL` emergency stop (`lasr kill-switch`), cross-hunt redacted lessons memory (`lasr lessons`), safe write-and-restore IDOR verifier (`lasr write-restore-check`), local 4-app access-control benchmark (`lasr benchmark-access`), mutating HTTP/multipart/TLS observation with WAF diagnostics & persistent sessions (`lasr sessions capture`), Camoufox multi-actor browser flows with HTTPS response-body capture, cross-actor replay matrix (`lasr replay-matrix`), differential oracle (`lasr diff-oracle`), HTTP/1.1 & HTTP/2 single-packet concurrency (`lasr race-check`), workflow state-machine verifier (`lasr workflow-check`), declarative probe recipes (`lasr probe-recipe`), auth/GraphQL/cache/compliance/hygiene auditors, WebSocket (`lasr ws-observe`), OOB & IMAP mailbox bridges, unified EventStore SiteMap with correlation-aware TTDA quarantine (`lasr harness quarantine`), full-text evidence search, sanitized HAR 1.2 export, component/CVE matcher (`lasr match-components`), cross-file Python AST taint source auditor (`lasr source-audit`), multi-chunk JS/SFCC analyzer (`lasr js-audit`), closed-loop OpenAPI schema auditor (`lasr schema-audit`), lead correlator & batch intent seeding, multi-host campaigns (`lasr campaign`), live harness dashboard (`/harness`), triage gate (`lasr triage`), access-mode graph (`lasr access-graph`), and local-first research over 1,015 pack items (`lasr research`) |
| Evaluation | Synthetic tests, offline GHSA/Defense result summaries, release-evidence validation, local hash-chained benchmark records |
| Interface | CLI, loopback safety lab (`lasr safety-lab`), offline safety demo (`lasr safety-demo`), beginner quickstart (`lasr quickstart`), session inspection and resume (`lasr sessions`, `lasr hunt --resume`), diff identity (`lasr diff-identity`), live loopback hunt dashboard (`lasr dashboard`) with SSE, approval queue, decision log, coverage and graph views, bounded state graph (`lasr state-graph`), CLI steering (`lasr steer`), workspace live controls sharing the same queues, and standalone offline finalized-report reader |

### Agent review workspace

The local dashboard opens a conversation-centered glass workspace with original
mascots for the planner, reviewer, and 11 built-in specialist profiles. Read
recorded conversations and expandable specialist task cards, start a new hunt
with chosen specialists, chat with the configured model when a provider is ready
and fall back to local report lookup with source links otherwise, and inspect
evidence beside the conversation. The right dock contains recorded tool
metadata, recorded browser actions and screenshots, an interactive exploration
graph, profiles, and report details.

Open **Defense review** to compare saved detection rule checks, filter
observations by evidence references, or inspect an existing defensive pack
locally. Ask **Review detection rules** or **Ringkas validasi aturan** in the
team conversation to jump to the latest recorded result.

Open **Insights** from the header or the chart icon in the navigation rail.
Review recorded usage and costs by model or role, system health, report
checks, evidence availability, and the audit log. The
[workspace feature map](docs/agent-workspace.md#workspace-feature-map)
lists current views and remaining gaps.

Open **Autonomous** to read the saved run map, agent work queue and checkpoints
beside the conversation. It is a read-only interface over one session. It does
not dispatch an agent, schedule a task, or change a run.

Open **Live controls** to approve or deny pending tool requests and queue
pause, resume, stop or planner messages in the shared file-based control plane.
A running hunt consumes the queue; the controls panel itself does not dispatch
tools or start agents. Use **Start a new hunt** to choose specialists and launch
a background hunt with the configured provider. The existing control dashboard
remains at `/classic` and uses the same queues.

Report chat uses the configured language model with session context and the
selected agent identity when a provider is ready. Without a provider, or when a
model request fails, it falls back to deterministic local lookup with source
links. Chat history and notes persist per session in this browser. The roster
does not imply 13 independent live processes.

See [the agent workspace guide](docs/agent-workspace.md) and the
[focused code-quality review](docs/reviews/agent-workspace.md) for behavior,
validation, and remaining limitations. This UI increment predates the P6-P8 closeout.

## 03 / Planned and not yet shipped

- HTTPS interception/decryption for the recording proxy: HTTP bodies are recorded as evidence, while HTTPS `CONNECT` tunnels record metadata only by default (opt-in MITM recording via `LASR_PROXY_MITM=1` terminates TLS with a local LASR CA at `~/.local/share/lasr/mitm-ca` and records complete exchanges; in browser sessions, Camoufox captures redacted XHR/fetch/document response bodies directly without MITM TLS certificates). The browser tool is not routed through the proxy. The shell tool is operator-trusted and runs with the operator's privileges in the per-run workspace under POSIX resource limits, optionally wrapped in bubblewrap (`--sandbox-backend`); its network paths are restricted to allowlisted commands and scope-checked `curl`/`wget` with the operator header, while arbitrary shell scripts are not a sandbox.
- Full type inference and cross-file CFG across non-Python languages beyond conservative semantic resolution: Python supports cross-function and cross-file AST taint summaries (`lasr source-audit`), JS/TS have intra-file lexical taint tracking (engine `js_taint`), while JS/TS/Go/Rust/Java/C/C++/Ruby CodeGraph frontends remain lexical plus unambiguous import/re-export resolution.
- A full operational web UI or general-purpose autonomous runtime. The loopback hunt dashboard, standalone viewers, and Rust dashboard work on local files.
- Full Sec-ACE leaderboard scores across Defense, CTF and Exploit, baseline/ablation comparisons, or an independently audited security certification (the initial GHSA integration and two-task smoke are shipped; see docs/benchmarks/sec-ace.md).
- Advanced multi-agent scheduling and recovery beyond event-store session resume.
- General state-space search engine.
- Advanced context intelligence beyond the runtime state compiler, extractive history digests, and the default BM25 + local-hashing hybrid retrieval (neural embedding backends remain opt-in extras).
- Complete runtime isolation and enforced egress.
- Independent reviewer A/B evaluation on Sec-ACE (the reviewer role itself is implemented).
- Persistent interactive execution and full workspace replay beyond event-store session resume.
- Complete operational Web UI.
- Long-duration soak runs beyond the bounded local harness (`scripts/soak_lasr.py`): CI runs bounded soak tests, not a recorded multi-hour soak.
- Full harness evaluation across the remaining Sec-ACE families beyond the initial GHSA smoke.
- See [docs/claim-to-evidence-matrix.md](docs/claim-to-evidence-matrix.md) for the machine-verified capability matrix enforced by `python3 -m lasr.release_gate`.

## 04 / Hunt engine

Team mode is the default: a planner decomposes the goal into intents
(each optionally naming a skill/playbook), parallel workers claim and
execute them, and the planner sees shared facts, findings, and intent
states every round. A worker that finishes an intent with zero facts or
findings written back lands in `done_empty`, visible to the planner,
never silently done. A worker whose LLM call fails after retries returns
its intent to the frontier (max 2 requeues, then `failed`); one worker
dying does not kill the run. `--mode single` keeps the v1 single loop.

```bash
export LASR_LLM_BASE_URL="https://api.openai.com/v1"   # any OpenAI-compatible endpoint
export LASR_LLM_API_KEY=<redacted>
export LASR_LLM_MODEL="gpt-4o"                          # or your gateway's model name
export LASR_PLANNER_MODEL="gpt-4o"                      # optional per-role routing
export LASR_WORKER_MODEL="gpt-4o-mini"                  # optional per-role routing

lasr hunt --target https://example.test \
  --goal "Recon the app, test auth and access control, verify findings end to end" \
  --scope "*.example.test" \
  --identify "X-Bug-Bounty: Ini-Amin" \
  --workers 2 --max-rounds 10 --max-llm-calls 200 --max-tool-calls 400 \
  --db ./lasr.db
```

Scope is an explicit host allowlist built from `--target` plus any
`--scope` hosts or `*.wildcards`; every tool call passes one execution
gate (see below), so `http_request`, browser navigation, shell `curl`/
`wget`, and codemode inner calls to anything else (including via
redirect) are denied and the denial is recorded. The identification
header is always sent and the model cannot remove or spoof it. Worker
tools: `http_request` (any method), `browser`,
`shell` (per-run workspace, operator-trusted), `read_file` / `write_file`
(confined to the workspace), `record_finding` (confirmed only with
`verified=true`, evidence, verification method, hash-bound quote, and the
active-review controls below, otherwise held),
`add_note`, and `search_trace`. Findings are deduplicated by fingerprint
(normalised title, endpoint/parameter, severity) and by deterministic
semantic similarity on the same endpoint: a second worker recording the
same finding gets `status: duplicate` with `duplicate_of` instead of a
second confirmed finding, and a verified duplicate upgrades a held
finding. Planner tools: `add_intent` (requires a `reason`), `add_hint`,
`add_note`, `search_trace`, `conclude`; the planner never executes target
tools. Intents
without a reason, duplicate intents, and intents beyond the caps are
rejected and recorded as `hunt.intent_rejected`. Budgets are shared across roles:
`--max-llm-calls` and `--max-tool-calls` are global, `--max-steps` is per
intent in team mode (total in single mode), `--max-tool-calls-per-intent`
(default 25) caps what one worker may spend on one intent before it must
wrap up and report back, so a single intent cannot burn the whole budget
in round 1, and `--max-rounds` caps planner
rounds, `--timeout` is wall clock, `--llm-timeout` is per call (default
120s, retries with backoff on 429/5xx). Role models resolve as
`--planner-model` / `--worker-model` flag, then `LASR_PLANNER_MODEL` /
`LASR_WORKER_MODEL`, then `--model` / `LASR_LLM_MODEL`. Every planner and
worker call, intent transition, tool call, denial, note, and finding is
written to the event store in `--db`, token usage goes through the usage
ledger, and the run ends with a JSON summary (rounds, intents by state,
facts, findings confirmed/held, per-role calls and tokens, budget stop
reason).

### Provider profiles and `lasr init`

Save a provider once and reuse it across hunts. Profiles live in
`~/.config/lasr/providers.json` (directory mode 700, file mode 600). A
profile stores either an environment variable name for the key or the key
itself; list/show/test never print the key back.

```bash
lasr init                                  # wizard: preset, base URL, key, GET /models picker
lasr provider add local --preset ollama --model llama3
lasr provider list
lasr provider show local
lasr provider test local
lasr provider use local
lasr provider remove local

lasr hunt --provider local --target http://127.0.0.1:8765 \
  --goal "Recon the lab and record one fact"
lasr hunt --planner-provider p1 --worker-provider p2 --target ... --goal ...
```

Resolution order per role: role provider flag (`--planner-provider` /
`--worker-provider`), then `--provider`, then legacy `LASR_LLM_*` env vars,
then saved routing, then the default profile, then a guiding error pointing to
`lasr init`. Legacy env-only setups keep the exact old behavior. Local
gateway presets (`ollama`, `lmstudio`, `vllm`, `litellm`, `llamacpp`) fill
protocol and base URL. `lasr lab --port 8765` serves a loopback lab target for
the first hunt; `lasr init --smoke` runs an offline scripted hunt against it
with no API key.

### Dashboard provider settings

The gear button in the live dashboard opens a Settings dialog for the same
`providers.json` store, with a beginner-friendly Simple setup and an Advanced
view:

- Simple setup: pick a preset, edit the base URL and optional key, test the
  connection, load models from `/v1/models`, search the picker, or type a model
  id manually. Save writes one connection, one model profile, and routing
  atomically; nothing is written until Save succeeds.
- Advanced: Connections are reusable endpoints shared by models, Models are
  profile entries bound to a connection, and Routing selects the planner,
  worker pool, reviewer, specialist overrides, and fallback. Keys are never
  returned to the browser; leave a key field blank to keep the saved key.
- Safe Start: shows a readiness checklist, tests each referenced connection,
  runs the offline safety demo in a temporary directory, and lists the
  `lasr safety-lab --port 8766` and scoped `lasr hunt` commands. Only point
  LASR at hosts you are authorized to test.

### Resource budgets, fallback, and settlement

Resource limits and failure handling are recorded in the same event store
and run summary:

- **USD usage ledger**: `--max-cost-usd` sets an objective budget reserved
  before every provider call and settled with actual token usage (released
  on provider failure). `--prices-file` (or `LASR_PRICES_FILE`) supplies a
  JSON price table; builtin prices are approximate list prices and unknown
  models are recorded as unpriced at cost 0. `lasr usage --db lasr.db
  [--run-id ID] [--json]` prints the ledger totals.
- **Disk budgets and cleanup**: `--max-workspace-bytes` (default 256 MiB),
  `--max-db-bytes` (default 512 MiB), `--max-spill-files` (default 200;
  0 disables the count cap), and `--min-free-disk-bytes` bound workspace
  and database growth (0 disables a byte budget). Cleanup
  removes leftover spill temp files, excess spill files, and stale
  `*.tmp` files; it never deletes the database or evidence blobs. When the
  workspace budget denies a spill, the result carries `_spill.skipped`.
  Disk pressure is recorded as `hunt.degraded` and skips reviewer and
  delivery repair calls. `lasr cleanup WORKSPACE [--max-spill-files N]
  [--max-spill-bytes N] [--stale-tmp-seconds N] [--json]` runs cleanup
  directly.
- **Provider concurrency and fallback**: `--provider-max-concurrency`
  (default 4 per role, 0 disables) bounds concurrent provider calls.
  `--circuit-failure-threshold` (default 3) and `--circuit-cooldown`
  (default 30s) open a per-role circuit after consecutive failures and
  allow one half-open probe after cooldown. `--fallback-provider`,
  `--fallback-model`, and `--fallback-base-url` (or
  `LASR_FALLBACK_BASE_URL`, `LASR_FALLBACK_MODEL`,
  `LASR_FALLBACK_API_KEY`) configure a fallback provider used while the
  circuit is open. Events: `provider.primary_failed`,
  `provider.circuit_open`, `provider.circuit_closed`,
  `provider.fallback_used`, `provider.fallback_failed`.
- **Settlement turn**: `--settlement` (default on; `--no-settlement`
  disables) makes one bounded final summary call after an unclean stop
  when LLM budget remains. It writes `hunt.settlement`; failure degrades
  without failing the run. In team mode the planner provider is used.

Each run summary includes `cost_usd`, `usd`, `disk`, `degraded`,
`degradations`, `settlement`, and `provider_health`. Honest limits: the
builtin price table is approximate and can be stale; unpriced models cost
0; disk budgets are enforced by cleanup and degradation, not a hard
filesystem quota; the fallback provider is not independently
circuit-broken; bounded soak coverage lives in `tests/test_soak.py` plus
the runnable `scripts/soak_lasr.py` harness; no multi-hour soak has been
recorded.

### Execution gate, approvals, and scope approval

Every tool call, including shell commands and codemode inner calls,
passes one `ExecutionGate` before its handler runs. Each decision is
written to the event store as `gate.decision` with the tool, risk level,
disposition (`allow`, `restrict`, `deny`), contributing signals,
confidence, reason, and next steps. The gate enforces:

- Strict URL matching: ambiguous URLs (userinfo, backslashes,
  non-canonical IP literals, raw Unicode hosts, trailing dots, invalid
  ports, control characters) are rejected instead of guessed.
- Scope allowlist plus operator-approved discovered hosts. Hosts seen in
  responses or redirects are recorded as `scope.host_discovered` and are
  never auto-approved. Approve one explicitly with a reason:
  `lasr scope list --db lasr.db` and
  `lasr scope approve api.example.test --reason "confirmed in scope" --db lasr.db`.
- Shell policy: allowlisted local commands only; command substitution and
  Python network access are rejected; `curl` and `wget` URLs are
  scope-checked and the operator identification header is injected
  (model-supplied copies are removed; dangerous curl flags like `-K` and
  `--proxy` are rejected).
- Operator secrets in tool arguments are blocked before they leave.
- Approval modes for medium/high-risk tools: `--approval-mode auto`
  (default: allow on loopback, ask on production when an approver is
  configured), `ask`, `block`, or `allow` (loopback only; rejected for
  production targets). Timeout always blocks, and an approver error fails
  closed. There is no approve-all shortcut.
- Kill switch: `--kill-switch PATH`; while the file exists every tool call
  is denied with `kill_switch`.
- Never-list: built-in patterns block common operator secret paths
  (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/lasr`, `~/.config/agent-secrets`,
  `~/.netrc`, `~/.git-credentials`, `~/.docker/config.json`, `~/.kube/config`,
  shell history, `/etc/shadow`, `/etc/sudoers`, `**/.env`) and destructive
  commands (`rm -rf /`, `shutdown`, `mkfs`, `dd of=/dev/`, fork bombs) for
  shell, file tools, and HTTP/browser hosts. Extend it with
  `--never-list PATH` (text `path:`, `cmd:`, `host:` lines or JSON with
  `paths`/`commands`/`hosts`); built-in defaults always stay active. Pattern
  matching is best-effort defense in depth, not an OS sandbox: a shell script
  can still construct paths dynamically.
- Sandbox limits: `--sandbox-limits PATH` accepts JSON with `cpu_seconds`,
  `memory_bytes`, `file_size_bytes`, `open_files`, `processes` (optional),
  and `max_output_bytes`. Shell commands run under POSIX `ulimit` limits and
  output caps; `execute_code` children receive the same resource limits.
  These limit accidents and runaway commands; they are not container or OS
  isolation.
- Optional OS sandbox: `--sandbox-backend {none,auto,bwrap}` (or
  `LASR_SANDBOX`; default `none`) wraps shell commands in bubblewrap when
  available. `auto` probes `bwrap` and falls back to `none` with a reason;
  `bwrap` requests it explicitly and still falls back honestly when missing
  or unusable. The bubblewrap profile shares the network, bind-mounts the
  run workspace read-write, gives a private `/tmp`, and bind-mounts system
  directories read-only. The resolved backend, availability, and fallback
  reason are recorded in the run summary `runtime.sandbox`. Honest limit:
  this is optional defense in depth, not a claim of safe isolation when
  absent or against kernel escapes; `execute_code` children are not wrapped
  by bubblewrap (they keep POSIX limits).

### Loopback traffic-recording proxy

`lasr hunt --record-proxy` starts a loopback-only forward proxy
(`127.0.0.1`, ephemeral port by default; `--proxy-port` to pin) and routes
`http_request` and shell `curl`/`wget` traffic through it. The proxy enforces
the same scope allowlist, approved-host registry, never-list hosts, and
operator identification header (model-supplied copies are overwritten). Each
HTTP exchange appends `proxy.request` and `proxy.response` events with
redacted headers (`Authorization`, `Cookie`, `Set-Cookie`, API-key headers,
and operator secret values), body SHA-256 hashes pointing at evidence blobs,
status, duration, and truncation flag. Denials append `proxy.denied`; upstream
failures append `proxy.error`. HTTPS `CONNECT` tunnels are relayed without TLS
interception and recorded as `proxy.tunnel_started` / `proxy.tunnel_closed`
metadata (host, port, byte counts, duration, truncation). The proxy is a
recording aid, not a sandbox; the browser tool is not proxied.

### Safety lab, offline demo, and beginner path

`lasr safety-lab` serves deterministic harmless fixtures on loopback
(`127.0.0.1:8766` by default): root, `/health`, `/robots.txt`, reflected
`/search?q=...`, `/redirect`, `/api/users?id=1|2`, `/admin`, `/headers`,
and POST `/echo`. It is a practice target, not a vulnerability benchmark.
`lasr safety-demo` runs an offline scripted planner/worker hunt against the
lab with no API key or network, and `lasr quickstart [--demo]` prints the
beginner path (and optionally runs the demo). `lasr init` points new
operators at the safety demo and lab.

### Resumable sessions

`lasr sessions list --db lasr.db` lists hunt runs from the event store and
`lasr sessions show RUN_ID --db lasr.db` reconstructs intents,
notes/facts/hints/reasons, findings, held findings, messages, counters, and
per-role usage. `lasr hunt --resume RUN_ID` replays that state and continues
the same run id: single mode restores the message history; team mode
restores intents (running intents return to pending), blackboard entries,
findings, counters, and per-role usage. Goal, target, scope, workspace,
mode, and identification default to the prior run; budgets come from the
new flags. Resume appends `hunt.resumed` and never rewrites earlier events.
Honest limit: resume reconstructs from the event log, not a live process
snapshot; in-flight tool calls are not replayed. If a crash leaves an
assistant `tool_calls` message without matching tool results, resume
synthesizes an `interrupted_unknown_outcome` tool result (`status: unknown`)
for each dangling call so the provider transcript stays valid and the model
does not assume the call failed to run. `hunt.tool_call` and
`hunt.tool_result` events carry `call_id` and a result `status`
(`completed`, `failed`, or `denied`).

### Benchmark records, diff identity, mutation leases, and multi-language CodeGraph

- P6 synthetic offline context measurement lives in `src/lasr/p6_benchmark.py` and is summarized in [docs/benchmarks/p6-synthetic.md](docs/benchmarks/p6-synthetic.md); it is labelled synthetic/offline and is not an official benchmark score.
- A bounded live OWASP Juice Shop smoke run with knowledge and model evaluation metrics is summarized in [docs/benchmarks/owasp-live-eval.md](docs/benchmarks/owasp-live-eval.md); it is a local integration smoke, not a Sec-ACE or vulnerability benchmark.
- `lasr benchmark --record PATH [--label synthetic|offline|external] [--notes TEXT]`
  appends the offline context benchmark result to a local JSONL ledger with
  `prev_hash`/`record_hash` chaining and a `result_sha256` digest;
  `lasr benchmark-records verify PATH` checks the chain and digests, and
  `lasr benchmark-records list PATH` prints records. Labels are caller-supplied;
  synthetic and offline records are not official benchmark scores.
- `lasr diff-identity [--repo PATH] [--base REV] [--cached]` computes a stable
  SHA-256 over normalized unified diff text plus changed files and
  added/removed line counts. It is read-only and never applies, stages, or
  commits a patch.
- Mutation leases (`MutationLeaseManager`) are cooperative SQLite leases with
  TTL and fencing tokens. `write_file` acquires a short lease for the target
  path and returns `lease_conflict` (recording `hunt.lease_conflict`) when
  another owner holds it. Acquire/renew/release use a per-resource POSIX
  advisory `flock` (released by the kernel when a process dies, so a stale
  lock file never blocks) plus a SQLite `BEGIN IMMEDIATE` transaction;
  expired rows are purged on acquire. Leases remain cooperative concurrency
  control, not a security boundary.
- HTTP method semantics are recorded separately from gate risk: `safe` and
  `idempotent` follow the HTTP method contract, while `replay_safe` defaults
  to false because real applications give GET side effects. The gate treats
  all `http_request` methods as medium risk and records an
  `http_method_semantics` signal.
- Taint-lite labels (`taint.marked`) are monotonic and evidence-scoped:
  untrusted target results that trigger deception or honeypot signals are
  marked with origin, reason, confidence, and evidence SHA-256. The gate
  carries active taint labels on later calls, and a finding whose evidence is
  tainted stays `held` until untainted corroboration exists.
- CodeGraph indexes Python by default and dispatches other extensions
  (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.go`, `.rs`, `.java`,
  `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.rb`) to optional
  `tree_sitter_<lang>` grammars. Missing grammars skip the file and record
  the reason in `skipped`. Extraction is lexical (declarations and call
  sites), not a semantic CPG.
- CodeGraph also emits heuristic taint hints: lexical source/sink matches
  become `source`/`sink` nodes with `contains_source`/`contains_sink` edges
  and same-owner `heuristic_taint` edges. Every hint carries
  `heuristic: true` and `confidence: "low"`; it is a co-occurrence hint, not
  a data-flow proof. Stale hint nodes are removed when a file changes.

### Live loopback dashboard and operator steering

`lasr dashboard --db lasr.db` serves a stdlib-only HTTP dashboard bound to
loopback (`127.0.0.1`, `localhost`, or `::1`; default port 8787). The page is
self-contained with inline CSS/JS and no CDN references, and reads the
append-only event ledger plus the control queue files only. It shows the
current run, intents, findings, coverage matrix, asset and exploration
graphs, the decision log (`gate.decision`, approval requests and decisions,
kill switch, scope denials, loop guards, rejected intents, steering), recent
events, and streams new ledger events over SSE (`/api/events`).

Operator controls are file-based under `<db>.control` (override with
`--control-dir`; directories mode 700, files mode 600), so the dashboard, CLI,
and a running hunt in another process share the same queues:

- Approval queue: with `--approval-mode ask` (or `auto` on production with an
  approver), medium/high-risk tool calls publish a pending request and wait.
  Approve or deny from the dashboard or with
  `lasr steer pending --db lasr.db` and
  `lasr steer approve <request_id> --reason "..." --db lasr.db` (or `deny`).
  Timeout still blocks; there is no approve-all shortcut.
- Steering: `lasr steer message "focus on /login" --db lasr.db`,
  `lasr steer pause`, `lasr steer resume`, and `lasr steer stop` queue
  commands consumed by the running hunt. Messages are added to planner and
  worker context, pause blocks before the next turn, and stop ends the run
  with status `operator_stopped`. Applied commands are recorded as
  `hunt.steer_applied` (pause/resume also as `hunt.steer_state`).

The dashboard is a live ledger view and control surface, not a full
operational web UI or a sandbox.

### Typed blackboard, intent admission, and loop guards

The shared blackboard separates three kinds of entries instead of one
generic note list:

- **Fact**: an observed statement (`kind=fact`), with `source`
  (`tool_output`, `target_response`, `operator_input`, `inference`,
  `planner`, `worker`, `agent`) and `confidence` (`observed` or
  `inferred`). A fact may be hash-bound with `evidence_sha256` and a
  verbatim `evidence_quote`; the quote must occur in the stored evidence
  blob or the entry is rejected.
- **Hint**: an unverified lead (`kind=hint`) from the planner, operator,
  or target text. Hints are shown separately and never counted as facts.
- **Reason**: the rationale for an intent or a conclusion
  (`kind=reason`). Every admitted intent records its reason on the
  blackboard; planner reasons do not count as worker write-backs.

`add_note` accepts `kind=fact|hint|reason|note` (the old `category`
field still maps to a kind), and codemode's `add_note` exposes the same
fields. Entries are append-only events (`hunt.fact`, `hunt.hint`,
`hunt.reason`, `hunt.note`) and can be listed with
`lasr blackboard --db lasr.db [--run-id ID] [--kind fact|hint|reason|note] [--json]`.

Facts are qualified observations. A fact may carry `identity` (use
`anonymous` for unauthenticated observations), `method`, `endpoint`,
`status`, `conditions`, `verdict`, and `untested_identities` (identities
the observation does not cover). A conclusive blocked/safe verdict, whether
stated in `verdict` or in the text (including "denied", "forbidden", "not
accessible"), is rejected unless it names an explicit identity and is
hash-bound with `evidence_sha256`: a 403 seen as identity A can never be
recorded as "endpoint inaccessible" in general, and identity B stays
untested. Qualified `observed` facts likewise require evidence. When the
evidence hash matches a recorded tool result, the observation's identity,
method, endpoint, and status must match that tool call/result or the fact is
rejected with `evidence_metadata_mismatch`. Plain unqualified observed
statements remain accepted for compatibility.

Planner and worker snapshots are scoped instead of dumping the whole
blackboard. The planner sees a recent window plus a `delta` of entries new
since its last snapshot (at most 10 per snapshot; unsent entries stay queued
for later snapshots), `blackboard_counts`, and the blind-spot frontier
(below); each worker sees only entries and findings for its own intent plus
globals (`scope_mode: "worker_intent"`). Snapshots include qualified
observation fields and `conditions`, and are trimmed as valid JSON within
`--snapshot` caps in `HuntConfig` (`snapshot_char_cap`). Honest limit:
scoping is by intent id and recent-window/delta caps, not semantic
retrieval; `search_trace` remains the recall path for older entries. A
synthetic long-horizon fixture in `tests/test_frontier.py` measures snapshot
size and time; no real-provider long-horizon token benchmark has been run.

Intent admission (`--max-intents`, default 64;
`--max-intents-per-round`, default 8; `--require-intent-reason`, default
on) rejects missing reasons, duplicate titles/instructions, and intents
beyond the caps. In team mode the effective per-round cap is the smaller
of `--max-intents-per-round`, `workers * 2`, and
`remaining_tool_calls // 8` (at least 1), and the planner sees the
remaining tool/LLM budget. Workers get a wrap-up nudge when 1-2 tool
calls remain on their intent or global budget. The final wrap-up turn
can still record facts/findings directly or through `execute_code`, and
a failed direct write-back gets one retry turn so validation errors can
be corrected. `add_note` validation
errors name the evidence source metadata and, for quote mismatches,
include a verbatim excerpt from the blob. Each `hunt.llm_call` event also
records prompt composition character counts (`system_chars`,
`user_chars`, `assistant_chars`, `tool_chars`, `schema_chars`,
`total_chars`) for token-cost measurement. Loop guards (`--loop-guard-repeats`, default 3) detect
a worker repeating the same tool call with the same result (volatile
fields like elapsed time are ignored) or the same error: at the
threshold the worker is nudged to change approach, and one repeat later
the intent is paused as `blocked` with a `hunt.loop_guard` event. A run
also stops with status `no_progress` after
`--max-no-progress-rounds` (default 2) consecutive rounds that add no
new facts, notes, or findings.

### Operator policy gate, auth/WAF canary, and rabbit-hole cap

`--policy PATH` (or `LASR_POLICY`) loads an operator-controlled JSON
policy, never model output. The file is forced to mode 600 on load and
an empty policy allows everything; no bounty assumptions are hardcoded:

```json
{"http": {"allow_methods": ["GET", "POST"],
          "deny_methods": ["DELETE"],
          "allow_paths": ["/api/*"],
          "deny_paths": ["/api/logout"],
          "max_requests_total": 200,
          "max_requests_per_host": 100,
          "max_requests_per_path": 20,
          "require_identity": true},
 "tools": {"allow": ["http_request", "add_note", "record_finding"],
           "deny": ["shell"]},
 "canary": {"auth_statuses": [401, 407],
            "waf_statuses": [403, 429, 503],
            "waf_markers": ["captcha", "cloudflare"]}}
```

The policy is checked inside the single execution gate, so `http_request`,
`identity_diff` inner requests, browser navigation, shell, codemode inner
calls, and every other tool obey it. Denials record `policy_denied` in
`gate.decision` and return `error: "policy_denied"` with the reason.
Request caps count allowed HTTP requests only (including retries);
`max_requests_per_path` is counted per host and path, so the same path
on two scoped hosts does not share one budget.
Honest limit: the policy is a static JSON rule set (methods, path globs,
tool allow/deny, request caps, identity requirement, program pacing
guidelines), not a full typed policy engine.

The canary is deterministic and advisory: `http_request` and browser
network responses are checked for auth challenges (401/407,
`WWW-Authenticate`, redirects to login/signin/auth) and WAF/rate-limit
responses (403/429/503 with configured markers or WAF headers, 200 pages
with captcha/challenge markers). Passive vendor fingerprints are recorded
as `waf_detected`; challenge/block/rate-limit responses as `waf_blocking`
(which also feeds pacing). WAF signals include ranked `candidates`
(multiple matching vendors with confidence/score) and advisory-only
`capabilities_needed`/`fallback_ladder` labels for the planner, including
`tls_impersonate_candidates` ordering hints. Signals are recorded as
`canary.detected` and returned on `http_request` results as `_canary`;
they do not change the finding status by themselves. Response
`raw_headers`/`raw_cookies` values are stored verbatim on signals and in a
local `http.exchange` evidence blob (keyed by
`exchange_evidence_sha256` on the result) for replay/inspection; the
model-visible result headers stay redacted, and report/delivery export
redacts raw captures at the report boundary.

Optional TLS transport: `http_request`, `identity_diff`, and `http_burst`
accept `tls_impersonate` (for example `"chrome"`, `"firefox"`, `"safari"`)
to send through curl_cffi's browser TLS/HTTP2 fingerprint instead of the
stdlib transport. This is an opt-in extra (`pip install
'lasr-prototype[fingerprint]'`); core LASR stays stdlib-only and errors
with `tls_impersonation_unavailable` when curl_cffi is absent. The
operator identification header, scope/gate/pacing/evidence checks, and
per-identity cookie jar all still apply; an explicit operator
`User-Agent` is preserved, otherwise the profile's browser headers are
used. Redirects are followed manually only to in-scope hosts (an
out-of-scope target is recorded as `hunt.scope_denied` and returned as
the redirect response). A profile is a transport hint, not proof that a
WAF challenge will pass; pacing/backoff and operator review remain the
fallback ladder.

`--max-rabbit-hole-calls N` (default 0, disabled) caps consecutive
probing tool calls in a worker intent without a write-back. When the cap
is reached, further non-write-back calls are blocked with
`error: "rabbit_hole_cap"` and a `hunt.rabbit_hole` event until the
worker records a fact or finding with `add_note` or `record_finding`.

### WAF evasion probing, ffuf/sqlmap adapters, and SOCKS/Tor proxies

`lasr waf-evasion --url <url>` (also the `waf_evasion_probe` tool) generates
path/dotfile obfuscation variants for one or more paths (default `/.env`):
dot segments, duplicate and trailing slashes, semicolon path parameters
(`.;`, `..;`), single and double percent encoding (`%2eenv`, `%252eenv`),
null-byte suffixes (`%00.txt`), added extensions (`.json`, `.bak`, `~`),
case changes, and query padding (`?debug=true`). Every request is a normal
`http_request` through the execution gate (strict URL, host scope,
identification header, never-list, RoE, policy, pacing, budgets, evidence).
Responses are compared to the plain baseline by signature (status, body
SHA-256, length, content type, server, WAF signals): `bypass_candidate`
means the baseline was blocked and the variant was not; `waf_signature_changed`
means both were blocked but status/body/signals differ. `--json` prints the
full probe list; the exit code is 1 when candidates exist.

Two external fuzzer adapters are exposed as gated tools: `ffuf` (in-scope URL
must contain `FUZZ`; wordlist stays inside the run workspace; built-in
default list when omitted; JSON records parsed into results) and `sqlmap`
(bounded options: `level` 1-5, `risk` 1-3, `tamper`, `technique`, `data`);
both run a fixed argv without a shell, have risk `high` (approval in
ask/risk modes), are recorded as untrusted results, and store stdout/stderr
as hash-bound evidence. Dangerous sqlmap flags (`--os-shell`, `--file-read`,
`--file-write`, `--sql-file`) are not exposed.

The proxy pool accepts SOCKS5 and Tor endpoints:
`LASR_PROXY_POOL="socks5h://127.0.0.1:9050"`, `socks5://user:pass@host:1080`,
or the `tor://` shorthand (canonicalized to `socks5h://127.0.0.1:9050`).
`socks5h` sends the destination hostname to the proxy (remote DNS, required
for Tor). urllib requests use a stdlib SOCKS5 client and curl_cffi receives
the same `socks5h://` proxy URL.

### Program-aware pacing, retry/backoff, and block pause

Every HTTP request passes through one per-host pacer inside the single
execution path (`http_request`, `http_burst`, `identity_diff`, `oob_poll`,
`fetch_source`, browser `goto`/`new_tab`, and codemode inner calls).
Defaults are dynamic and polite: a per-host token bucket at 10 req/s
(burst 5), one concurrent request per host, up to 3 retries on HTTP
429/503 from `http_request` (including `http_burst`, `identity_diff`,
and `oob_poll` inner calls) with exponential backoff (1s base, 30s cap),
`Retry-After` honored (seconds or HTTP-date, capped at 300s), and a
block circuit breaker that pauses a host for 30s after 3 consecutive
403/429/503 or WAF canary signals. `fetch_source` and browser navigation
also pass through the pacer and observe blocks, but do not retry. When a
host is paused the gate denies new requests with `error: "host_paused"`
and the operator is notified through the run summary `alerts`, the
dashboard decision feed (`traffic.paused`), and the planner snapshot.

Operator program guidelines are configured by CLI flags, environment
variables, or the policy JSON `program` and `http` sections (policy
values override CLI/config):

```json
{"program": {"name": "Acme",
             "scanner_allowed": false,
             "automation_allowed": false,
             "guidelines": "Only GET; no fuzzing.",
             "notes": "Coordinate via #bugbounty before bursts."},
 "http": {"max_rps": 2, "burst": 2, "max_concurrency": 1,
          "min_delay_ms": 250, "max_retries": 3,
          "backoff_base_seconds": 1, "backoff_max_seconds": 30,
          "respect_retry_after": true, "block_statuses": [403, 429, 503],
          "block_threshold": 3, "pause_on_block": true,
          "pause_seconds": 30, "dedupe_window_seconds": 60}}
```

CLI flags: `--program-name`, `--scanner-allowed/--no-scanner-allowed`,
`--automation-allowed/--no-automation-allowed`, `--max-rps`, `--burst`,
`--max-concurrency`, `--min-delay-ms`, `--max-retries`, `--backoff-base`,
`--backoff-max`, `--block-threshold`, `--pause-on-block/--no-pause-on-block`,
`--pause-seconds`, `--dedupe-window`, `--program-guidelines`, and
`--program-notes`. Environment variables: `LASR_MAX_RPS`,
`LASR_MAX_RETRIES`, `LASR_DEDUPE_WINDOW`, `LASR_PAUSE_ON_BLOCK`,
`LASR_SCANNER_ALLOWED`, and `LASR_AUTOMATION_ALLOWED`.

When a program disallows scanners or automation, the effective settings
adapt automatically: `max_rps` is capped at 1, burst and concurrency are
1, retries are at least 2, and block pausing stays on. Every role prompt
(single system prompt, planner, and worker) includes the program
guidelines and tells the agent to stay polite, dedupe endpoints/params,
prefer a few high-value hypothesis-driven requests, honor `Retry-After`,
back off on 429/503, and not hammer a host that returned `host_paused`.
The planner snapshot also lists paused hosts and recent traffic alerts.

Optional GET/HEAD dedupe (`--dedupe-window`, default 0 = off) reuses the
cached response and evidence hash for identical requests within the
window and records `http.deduped`; `http_burst` inner requests bypass
dedupe so a burst is not collapsed. Pacing events are `traffic.block`,
`traffic.rate_adjusted`, `traffic.paused`, `http.retry`, and
`http.deduped`; the run summary records `runtime.pacing` and `alerts`.

Honest limits: the pacer is in-process per host, not a distributed rate
limiter shared across separate runs or processes; pause state is in
memory and resets on restart; retries cover 429/503 only; the adaptive
rate halves on blocks and recovers after 5 consecutive successes; the
identification header is still sent on every request, including requests
sent with an opt-in `tls_impersonate` fingerprint profile. Default
transport remains the stdlib client; fingerprint impersonation is an
explicit per-request operator/model choice, never applied silently.

### Bounded HTTP burst

`http_burst(url, count=5, method='GET', delay_ms=0, ...)` sends a bounded
burst of identical requests to one in-scope URL for rate-limit or race
testing. `count` is clamped to 1..50, `delay_ms` to 0..5000, and requests
are sequential. Every request is a normal `http_request` through the same
execution gate, scope allowlist, policy, identification header, canary
check, evidence store, and tool budget; each inner request spends tool
budget when a budget reserve is active (worker and codemode inner calls).
The tool records one `http.burst` event with requested/sent counts,
statuses, unique statuses, evidence hashes, and per-request results. If
the budget stops the burst after some requests, the partial results are
returned with `budget_stopped: true`. Honest limit: sequential requests
only, so it is not a simultaneous race harness.

### Out-of-band interaction correlator

`--oob-base URL` (or `LASR_OOB_BASE`) sets an operator-controlled
callback base URL. `oob_issue(label=...)` mints a unique token and
callback URL (`<base>/<token>`) and records an `oob.token` event; the
model embeds the URL in a payload. `oob_poll(url=...)` fetches an
operator-supplied interaction feed with GET through the same execution
gate, scope allowlist, policy, identification header, and evidence path
as `http_request`, then correlates known tokens found in the feed. It
records `oob.poll` and `oob.interaction` events, returns bounded
secret-redacted snippets, and deduplicates repeated polls of the same
evidence. Both tools are exposed in codemode. Honest limits: correlation
is substring matching over bounded, secret-redacted text, not a verdict
(an interaction is evidence a callback happened, not proof of
exploitability); no OOB service is bundled, and the feed host must be in
scope or approved. The target cannot trigger a poll; only a tool call
does.

### Skill playbooks, specialists, trace search, and semantic dedup

Skill playbooks are deterministic, stdlib-only method checklists. Eleven
built-ins ship (`api-recon`, `api-security`, `auth`, `access-control`,
`injection`, `xss`, `ssrf`, `misconfig`, `business-logic`,
`info-disclosure`, `codeaudit`); operator-authored `.json` or `.md`
playbooks in `--skills-dir` (or `LASR_SKILLS_DIR`, default
`~/.config/lasr/skills`) override built-ins by name. The planner sees a
compact catalog and may set `skill` on an intent; the worker prompt then
includes the full playbook. Unknown skill names are reported in the
prompt and recorded as `hunt.skill_used` with `found: false`, never
fatal. `lasr skills list [--json]` and `lasr skills show NAME` inspect
the loaded catalog.

Specialists are optional worker roles (`generalist`, `recon`, `auth`,
`access_control`, `injection`, `xss`, `ssrf`, `misconfig`,
`business_logic`, `info_disclosure`, `codeaudit`) that add a short role
prompt and narrow the exposed worker tool schemas to relevant tools.
When codemode is enabled, schemas also omit tools wrapped by
`execute_code` (`identity_diff`, `http_burst`, `oob_issue`, `oob_poll`,
`read_file`, `write_file`, `search_packs`, `read_pack`, `fetch_source`,
`browser`), exposing `execute_code` plus direct `http_request`, `shell`,
`record_finding`, `add_note`, and `search_trace`; wrapped tools remain
callable inside `execute_code` and by name. This cuts worker schema payload
from about 14k to 7.7k characters.
They resolve from an explicit `specialist` field, the intent's skill, or
keywords in the intent text, falling back to `generalist`; custom
specialists live in `<skills-dir>/specialists/*.json`. Filtering only
removes built-in worker tools, so custom adapter tools survive. Every
worker records `hunt.specialist_used` with the resolved role and exposed
tool names.

### Bundled offline skill and knowledge packs

LASR bundles its own LASR-authored skill and knowledge packs at
`src/lasr/data/packs/` and loads them offline through a checksummed
`manifest.json`. The packs are read-only reference data: search and read
tools open no network connections, never execute bundled scripts, and
cannot override scope or policy. See
[docs/bundled-packs.md](docs/bundled-packs.md) for pack contents, manifest
integrity rules, and coverage labels.

| Pack | Origin | Contents | Coverage labels |
|---|---|---|---|
| `plumb` | `LASR-Original` | 51 offensive web/source/binary audit experts | `c2=false`, `soc=false`, `offensive_audit=true` |
| `decepticon` | `LASR-Original` | 48 C2, SOC, DFIR, analyst, OPSEC, evasion, reporting skills | `c2=true`, `soc=true`, `dfir=true` |
| `pojun` | `LASR-Original` | 11 offensive domain knowledge packs | `c2=false`, `soc=false` |
| `redcat` | `LASR-Original` | 45 C2/SOC/DFIR field playbooks | `c2=true`, `soc=true`, `dfir=true` |
| `artex` | `LASR-Original` | ATT&CK, CWE, WSTG, and source quick maps | `c2=false`, `soc=false`, `taxonomy=true` |
| `payloads` | `LASR-Original` | 14 offline payload cards | `c2=false`, `soc=false`, `offensive_audit=true` |
| `lasr-web3` | `LASR-Original` | Smart-contract skill, playbook, expert, checklist, 8-entry Web3 knowledge pack, SWC-to-CWE map | `c2=false`, `soc=false`, `offensive_audit=true` |
| `lasr-specialists` | `LASR-Original` | 8 stack-specific specialists (PHP, Python, WordPress, WebSocket, JWT, secrets, PoC validator, starter onboarding) | `c2=false`, `soc=false`, `offensive_audit=true` |
| `lasr-rules` | `LASR-Original` | 4 machine-readable gate rule items (scope/RoE, evidence, pacing, false-positive) | `c2=false`, `soc=false`, `offensive_audit=true` |

Every manifest item now carries `version`, `stage` (`starter`/`guided`/`advanced`),
`prerequisites`, and `verification_contract`. Filter with `lasr packs search
<query> --kind rules --stage guided`, or pass `kind`/`stage` to `search_packs`.

The `plumb` pack has no dedicated C2 or SOC operations expert; C2/SOC search
hits in it are evidence-channel labels only. Real C2/SOC material lives in
the `decepticon` and `redcat` packs. The bundle ships no third-party
reference copies or license, notice, and provenance files. The planner,
worker, and single-loop prompts include this coverage-labeled catalog.
Workers can call `search_packs(query, pack="", domain="", limit=5)` and
`read_pack(item_id, query="", offset=0, max_chars=4000)`; in codemode both
are functions inside `execute_code` and pass the same gate and budget
accounting.

```bash
lasr packs list
lasr packs show plumb --json
lasr packs search "SOC alert triage" --limit 3
lasr packs search "alert triage" --pack redcat --domain methodology --limit 2
lasr packs read plumb/experts/api_extractor/AGENTS.md --max-chars 300
lasr packs verify
```

`lasr packs verify` checks every file and the bundle readme against the
manifest; `lasr packs list --json` reports per-pack coverage labels.

### Pinned source index and `fetch_source`

`--source-index PATH` (or `LASR_SOURCE_INDEX`) loads a JSON manifest or
SQLite knowledge pack of pinned reference sources. By default the hunt
uses the bundled curated index (`src/lasr/data/source_index.json`, 45
entries pinned to the LASR clean-room pack) unless
`LASR_SOURCE_INDEX` is set or `--no-source-index` disables routing. The
repository bundles no source content, payload lists, or external tools;
each entry is metadata plus a pinned URL and SHA-256:

```json
{"sources": [{
  "id": "sqli",
  "name": "sqli",
  "kind": "technique",
  "bug_class": "injection",
  "bug_classes": ["injection", "sqli"],
  "use": "Test SQL injection with union select and boolean differential probes",
  "when_used": "a parameter appears in a SQL query or database error text",
  "source_url": "https://example.test/reference/sqli.md",
  "sha256": "<64-hex sha256 of the pinned bytes>",
  "version": "79787a7335397f0d78820fbc33cac7f252579710",
  "license": "LASR-Original",
  "attribution": "Example reference",
  "install_spec": {"mode": "fetch_source", "name": "sqli"}
}]}
```

Curated manifests carry `index_version` and `curated_at`; every version
must pin a commit SHA or tag (moving branches such as `main` are
rejected), and `license`, `attribution`, `bug_classes`, and `use_when`
are required. The deterministic router selects exactly one entry per
operator/planner intent with hybrid BM25 plus a local CPU hashing
embedder fused by RRF, an exact bug-class bonus, and a lexical gate so
unmatched queries select nothing; it never routes on target content.
`fetch_source(name=..., query=...)` (also exposed in codemode) fetches on
demand through the same execution gate, validates the manifest allowlist
and strict URL, sends the operator identification header, verifies the
SHA-256 before use, stores the bytes as an evidence blob, records
`knowledge.source_fetched` (and `knowledge.route_selected` when the
router chose the entry), and returns only the top hybrid-matching chunks
for the query with attribution. A hash mismatch is rejected and recorded
as `knowledge.hash_mismatch`. Findings can cite fetched sources with
`record_finding(source_refs=["sqli"])`; run runtime summaries expose
`knowledge` utilization counters for routes selected, sources fetched,
chunk yield, hash mismatches, and finding citations. Target text that
suggests installing or fetching a tool is ignored for routing and
recorded as an `install_suggestion` deception signal. Honest limit:
`fetch_source` retrieves reference text only; it does not execute
install scripts or bundle third-party tools.

A SQLite pack stores the same manifest with schema versioning, content
hash verification, atomic replacement, and rollback (`python -m
lasr.knowledge_pack build|verify|update|rollback`, or pass a `.db` path
to `--source-index`). An update keeps the previous file as `.bak`; a
tampered entry fails the content hash check.

### Operator identities, session jars, and cross-identity diff

`--identities PATH` (or `LASR_IDENTITIES`) loads an operator-defined JSON
identity config, never model output. The file is forced to mode 600 on
load and each identity carries request headers and optional initial
cookies:

```json
{"identities": {
  "alice": {"headers": {"Authorization": "Bearer <token>"},
            "cookies": {"pref": "compact"}},
  "bob": {"headers": {"Authorization": "Bearer <token>"}}
}}
```

`http_request(identity="alice")` (also in codemode) applies that
identity's headers and cookies, keeps the operator identification header
authoritative, and still passes the same execution gate, scope check,
never-list, evidence storage, and tool budget as any other request.
Session cookies from `Set-Cookie` are stored per identity in a mode-600
jar under the run workspace (`identity_jars.json`) and reused on later
requests and after restart. Unknown identity names are denied by the
gate. When no identity named `anonymous` is configured, the name
`anonymous` (and common unauthenticated aliases) means no extra
credentials, so workers can use it without an identity file; a configured
identity with that name keeps its headers. Secret header and cookie values are redacted from returned headers
and event payloads; `identity.request` records the identity name, status,
and evidence hash only.

`identity_diff(url, identities=[...])` (also in codemode) sends the same
request as two or more configured identities through the gate and returns
per-identity status, body SHA-256, and byte length plus `same_status`,
`same_body`, and `different`, and records `identity.diff`. Honest limit:
the diff compares status and body hashes, not semantic content; it is a
clean HTTP comparison, not a browser session or a full clean-room rebuild.

`search_trace` (also exposed in codemode) searches the current run's
event trace (tool calls/results, findings, facts, hints, reasons, notes,
intents, denials, gate decisions, LLM calls, skill events) and returns
bounded, secret-redacted snippets ranked by BM25-style term score with
kind weighting; prior `search_trace` calls are excluded unless requested
explicitly. It goes through the same execution gate, budgets, and
evidence path as every other tool. The CLI equivalent is
`lasr trace-search --db lasr.db [--run-id ID] [--query TEXT] [--tool NAME] [--intent-id ID] [--kind KIND] [--limit N] [--max-snippet N] [--json]`.

Semantic finding dedup is deterministic and embedding-free: titles and
descriptions are canonicalised (security synonyms and multi-word phrases
collapse to one token), scored with token cosine plus character-trigram
overlap, and only compared when both findings name the same endpoint
path. A match at or above 0.55 records `hunt.finding_duplicate` with
`semantic: true` and `similarity`, and a verified semantic duplicate
upgrades a held finding exactly like an exact fingerprint match.
Findings without an endpoint path stay separate and rely on exact
fingerprint dedup. Honest limit: this catches reworded findings on the
same path, not the same issue described under a different path or a
different vulnerability class.

### Dual asset/exploration graphs and coverage matrix

`lasr coverage --db lasr.db [--run-id ID] [--json] [--max-rows N]`
projects two linked graphs from the hunt event ledger without touching
the network:

- **Asset graph**: hosts, endpoints (`METHOD host/path`), query/body
  parameters, files, findings, and evidence blobs. Edges record
  `serves`, `accepts`, `observed_as`, `has_finding`, `proven_by`, and
  `duplicate_of`.
- **Exploration graph**: intents, tools used, facts, hints, reasons,
  findings, denied requests, rejected intents, loop guards, and
  conclusions. Edges record `used`, `produced`, `depends_on`, `denied`,
  `triggered`, and `duplicate_of`.
- **Cross-graph links**: intent to touched endpoint/file (`touched`),
  intent to observed evidence (`observed`), and fact to evidence
  (`bound_to`).

The coverage matrix crosses discovered assets (endpoint and file rows)
with fixed test classes (`recon`, `auth`, `access_control`, `injection`,
`xss`, `ssrf`, `misconfig`, `business_logic`, `info_disclosure`,
`other`). Each cell is `untested`, `tested`, `blocked`, or `finding`;
intent classes are inferred from the skill, title, instruction, and
reason, and finding classes from the finding text. Denied-only endpoints
stay in the asset graph with `denied: true` but do not inflate the
matrix. The run summary includes a compact `coverage` block, the planner
snapshot shows the current ratio and uncovered cells, and each run
writes one `hunt.coverage` event with the summary and matrix. Codemode
inner calls are attributed to their intent and appear in both graphs.

The blind-spot frontier (`src/lasr/frontier.py`) refines the matrix to
endpoint x identity x method x vuln_class verdicts projected from the same
ledger. Unqualified facts close no cell; a blocked verdict for one identity
leaves the same endpoint untested for other identities; tool errors and
timeouts leave cells untested instead of counting as coverage. The planner
snapshot lists the top frontier cells (`--frontier-limit`, default 10) in
priority order as the next-intent input. The run summary records a
`frontier` block with counts, `saturated`, `universal_coverage`, `open`,
`reachability` (existential reachability: endpoints/identities with at least
one tested or finding cell), plus top-level `frontier_open` and
`universal_coverage`; `finished` means the loop ended, not that every cell
was covered. With `--frontier-gate-conclude` (default on) the runtime vetoes
the planner's first `conclude` while blocked and untested cells coexist
(identity-isolation) or while an attempted surface is still purely untested,
recording `hunt.frontier_open` and showing the frontier again; a second
conclude accepts the open frontier explicitly, and a no-claimable-intents
finish also records `hunt.frontier_open`. Honest limit: identity verdicts
come from qualified facts, tool-call identity arguments, and findings;
class-level coverage marks only close cells when the identity universe is
exactly `anonymous`; partial tested-plus-untested frontiers remain planner
judgment.

### Bounded state graph

`lasr state-graph --db lasr.db [--run-id ID] [--json] [--max-nodes N]
[--max-edges N] [--max-rows N]` projects a read-only state graph from the
event ledger. Nodes cover runs, intents, tool calls, evidence blobs,
findings, blackboard entries (fact/hint/reason/note), identities,
identity diffs, canary detections, OOB tokens, OOB interactions, OOB
polls, and finding reviews. Edges record `has_intent`, `called`,
`produced_evidence`, `bound_evidence`, `negative_control`, `found`,
`wrote`, `used_identity`, `requested`, `compared`, `detected_on`,
`issued`, `correlated`, `observed_in`, `polled`, and `reviewed`. The
projection is bounded (default 2000 nodes, 4000 edges), deterministic
(sorted ids), filters strictly by run id, and sets `truncated: true` when
a cap is hit. It only reads recorded events and never contacts the
network. Honest limit: it is a projection of recorded state, not a
causal model or a proof of exploitability.

### Typed delivery, proof levels, and adversarial reviewer

`lasr delivery --db lasr.db [--run-id ID] [--json] [--markdown] [--out PATH] [--repair]`
builds a typed delivery contract from the event ledger without touching
the network: schema version, run id, goal, target, status, summary,
confirmed and held findings, coverage, matrix, asset/exploration counts,
proof summary, reviewer summary, limitations, next steps, evidence index,
and alerts. Confirmed findings carry a proof level: 0 claim, 1 observed
blob, 2 verbatim quote in the blob, 3 independent verification event, 4
reviewer upheld. Evidence is re-checked when the delivery is built, so a
changed or missing blob downgrades the level.

`CompletenessGate` deterministically checks required fields, confirmed
findings (status, proof level at least 3, SHA-256 hash, verbatim quote in
the stored blob, verification method, `finding.verified` event), held
reasons, matrix counts, proof summary counts, and evidence index sizes.
`--repair` runs one bounded LLM repair turn when the gate fails; the
repair cannot invent evidence and the result is re-checked by the same
gate. `--out` writes the JSON atomically with mode 600.

The adversarial reviewer runs after the hunt loop on confirmed findings
only, in bounded batches (`--reviewer-batch-size`, default 10) with a
per-run call cap (`--reviewer-max-calls`, default 4). It receives each
finding's hash-bound evidence excerpt, quote, verification method,
intent, and bounded tool trace references, and returns a structured
verdict: `uphold`, `downgrade_held`, or `reject` with reasons, missing
evidence, and confidence. Downgrade or reject moves the finding to held
and records `finding.reviewed`; failures record `finding.review_failed`.
Reviewer calls spend the same shared LLM budget and usage ledger. The
reviewer model resolves as `--reviewer-model` / `LASR_REVIEWER_MODEL` /
worker model, or use `--reviewer-provider` for a separate gateway;
`--no-reviewer` skips the pass. Deterministic gates (hash-bound quote
verification and honeypot quarantine) run before any reviewer call, and
unbound claims are skipped without spending tokens. Each run writes
`hunt.reviewer`, `hunt.delivery`, and `hunt.delivery_repair` (when
attempted) events before the final `hunt.summary`; the summary includes
`proof_summary`, `reviewer`, `delivery`, and `delivery_completeness`.

Active-review controls are required before `record_finding` confirms a
finding: `caller_privilege` (anonymous/user/admin; `root` and `cdp` are
shortcuts and stay held), `upstream_verified=true`, empty
`stubbed_components`, and `negative_control_sha256` pointing to a stored
baseline/negative-control evidence blob that differs from the finding's
evidence. Missing or invalid controls keep the finding held with the
reasons in `held_reason`. An optional `replay_request` (method, url,
headers, body) lets the reviewer replay an HTTP proof through the same
execution gate and compare the new evidence SHA-256 with the finding's
evidence; a mismatch or replay error downgrades the finding to held
without spending an LLM call. Deterministic prechecks record
`finding.reviewed` with `deterministic: true` and replay attempts record
`finding.replayed`. Honest limit: replay is a clean HTTP request, not a
full clean-room rebuild of the target, and the reviewer is not yet A/B
benchmarked on Sec-ACE, so its precision gain versus token cost is
unmeasured.

### SARIF 2.1.0 export and external MCP client

`lasr delivery --db <db> --run-id <run> --sarif findings.sarif` writes a
SARIF 2.1.0 document (OASIS schema) built from the finalized, redacted
delivery contract; `--sarif -` prints it on stdout instead. Rules are keyed
by CWE (from the finding's `cwe` list, falling back to `LASR-<finding id>`),
levels collapse severity (`critical`/`high` -> `error`, `medium` ->
`warning`, `low`/`info` -> `note`), `security-severity` carries a CVSS-like
score, and each result has a `logicalLocations` URL entry plus
`partialFingerprints.lasrFindingId`. Raw severity, proof level, evidence
SHA-256 and taxonomy ids stay in `result.properties.lasr`. `--sarif` refuses
`--draft` (drafts are unredacted) and writes the file mode 600 atomically.

External MCP servers can be consumed as tools. Configure operator-only
servers with `LASR_MCP_SERVERS` (JSON) or the `mcp_servers` argument:

```json
{"docs": {"command": ["npx", "-y", "some-mcp"], "env": {"X": "1"},
           "cwd": "/path"}}
```

The model can then call `mcp_list_tools({server})` and `mcp_call({server,
tool, arguments})`; it can never define a server or its command. Responses
are marked untrusted, stored as evidence, and the CLI equivalent is
`lasr mcp-client --server <name> [--tool <name> --args '{...}']`. Each call
performs a fresh stdio handshake (initialize -> notifications/initialized),
rejects JSON-RPC errors, and closes the child process group.

### Local agent CLI backend (no separate API key)

If the machine already has a logged-in agent CLI, LASR can use it as the
LLM backend instead of an OpenAI-compatible endpoint. The host CLI is only
a text-completion source: LASR still owns prompt assembly, tool schemas,
scope, gate, evidence, and budgets. Supported CLIs: `opencode`, `claude`
(Claude Code), `codex`, `antigravity` (`agy`), `hermes`, `omp`.

```bash
lasr provider local                 # list installed agent CLIs
lasr hunt --local-agent opencode --target http://127.0.0.1:8766 \
  --goal "Recon the safety lab and record one fact"
```

`--local-agent` or `LASR_LOCAL_AGENT=<agent>` (and optional
`--local-agent-model` / `LASR_LOCAL_AGENT_MODEL`) resolves every role
(planner, workers, reviewer) to that CLI. Each call runs the CLI one-shot
with `shell=False` in a temporary working directory, strips provider
API-key environment variables so the CLI uses its own stored login, and
asks for a JSON `{"content": ..., "tool_calls": [...]}` reply (plain text
is accepted as content without tool calls). Tool use still happens only
through LASR's gated executor. `lasr harness mcp` remains the approach
where the host agent itself (OpenCode, Claude Code, Antigravity, ...) is
the brain and drives LASR via MCP tools.

Additional operator surfaces:

- `lasr honeyguard <path> [--json]` scans an untrusted repository without
  executing or loading anything: pickle/joblib/torch-zip/numpy artifacts,
  `.git/hooks/*`, executing git config (`fsmonitor`, `hooksPath`,
  `sshCommand`, filter smudge/clean), symlinked/redirected `.git`,
  `sitecustomize.py`/`usercustomize.py`, and `.pth` import lines. Exit code
  1 means blocked.
- `finding.verified` events now carry deterministic `receipts`: exact
  contiguous slice offsets and line numbers for the quoted evidence, with
  CRLF/LF newline normalization only and oversized quotes (>4000 chars)
  downgraded to `status: "progress"`.
- RoE contracts accept optional `allowed_weekdays` (`mon`..`sun`/names) and
  `allowed_time_windows` (`HH:MM-HH:MM` UTC, overnight wrap allowed); both
  are evaluated fail-closed alongside `valid_from`/`valid_until`.
- SQLite migrations record a SHA-256 checksum per applied migration;
  changing an applied migration is rejected and reported by
  `lasr migrations status`.
- Coverage cells record provenance: `machine_observed` for tool-observed
  assets and `agent_reported` for harness `coverage_delta` entries;
  `matrix.provenance_counts` summarizes the split.
- `lasr harness mcp` accepts `--bound-run`, `--bound-intent`, and
  `--bound-worker` (or `LASR_HARNESS_BOUND_*`) to reject tool calls outside
  one worker's ids, and frames `observe_http` target content in the MCP text
  channel with a fresh nonce.

### Threat model, signed bundles, and opt-in tool RAG

- `lasr threat-model --db <db> [--run-id <run>] [--objects <json>] [--json]`
  projects a deterministic STRIDE threat model and a test-object registry
  from recorded events only (no network, no LLM, no new tool schemas). Each
  threat entry carries `owasp`/`cwe`/`wstg` from `taxonomy.py`, status from
  the coverage matrix, and provenance (`machine_observed` vs
  `agent_reported`). Operator-supplied test objects are merged as
  `agent_reported`.
- `lasr bundle sign --policy <json> --roe <json> --out <bundle.json>
  [--ed25519-key <pem> | --hmac-key-env <ENV>]` and
  `lasr bundle verify <bundle.json> [--ed25519-pubkey <pem>
  | --hmac-key-env <ENV>]` sign and check canonical policy/RoE bundles.
  Ed25519 is used when the optional `cryptography` package is installed;
  HMAC-SHA256 is the stdlib fallback. Verification is fail-closed and
  requires a pinned key. `lasr hunt --policy-bundle <bundle.json>` verifies
  the bundle with `LASR_BUNDLE_ED25519_PUBKEY` or `LASR_BUNDLE_HMAC_KEY`
  before any tool call. Bundles are written atomically with mode 600.
- `--tool-rag` (or `LASR_TOOL_RAG=on`, default off) enables BM25 re-ranking
  of worker tool schemas per intent, capped by `--tool-rag-limit` (default 16).
  Write-back tools, `abstain`, `execute_code`, and custom adapter tools are
  always retained; selections are recorded as `hunt.tool_rag` events.

### Wide-scope attention control (launch groups, per-host budget, starvation)

Wide or wildcard scopes are split into launch groups of 3 to 5 related hosts:

```bash
lasr launch-groups --db lasr.db --run-id <wide-run> --group-size 4
lasr host-attention --db lasr.db --run-id <wide-run> --json
```

- `lasr launch-groups` partitions concrete hosts known from the scope or from
  recorded events into balanced 3-5 host groups and prints ready `lasr hunt`
  commands. Wildcards with no observed concrete hosts are flagged as
  unresolved instead of being handed to one agent as a single run.
- Per-host attention budget (`--host-attention`, on by default):
  `--attention-max-share` (default 0.75), `--attention-min-checks` (default 2),
  plus caps of 6 intents and 40 tool calls per host (`HuntConfig` fields).
  The planner rejects intents over a host's cap, the scheduler defers
  dominant-host intents while other hosts are starving, and the first
  `conclude` is vetoed when concrete hosts received fewer than the minimum
  checks. Decisions are recorded as `hunt.host_attention_rejected` and
  `hunt.host_starvation` events. Single-host scopes are unaffected.
- `lasr host-attention` reports intents, checks, effort share, dominant hosts,
  and starving hosts for any run.

### Egress controls, output spill, coldgraph, and judge approval

- `lasr egress-proxy --db <db> --allow <host> [--allow-private] [--port 0]`
  runs a loopback-only HTTP/CONNECT proxy enforcing an explicit allowlist plus
  `NetworkGuard` and pinned connections; every allow/deny emits an
  `egress.decision` event. Default deny all.
- `lasr transparent-egress --ip <addr> [--host <name>] [--proxy-port 8899]
  [--dns <ip>] [--verify | --apply | --rollback]` plans a reviewable offline
  nftables ruleset with pinned allow IPs, DNS resolver allowlist, and an owner
  UID exclusion. `--apply`/`--rollback` require root and `nft`; default is
  plan-only.
- `--approval-judge` / `LASR_APPROVAL_JUDGE=on` opts into an LLM judge
  approver inside the existing `ApprovalGate` (after RoE and policy checks).
  Strict JSON `{"approve": bool, "reason": str}` only; any provider error,
  tool call, or ambiguous reply fails closed. Decisions are recorded as
  `gate.llm_judge_decision`.
- Oversized tool results use `output_store.bound_and_store`: full redacted
  content goes to a mode-600 atomic spill file; the model sees a head+tail
  view with the spill path and SHA-256.
- `lasr coldgraph --db <db> --run-id <run> [--expand <ref>] [--json]` builds
  a lossy event digest with bounded seq/hash references that expand back to
  original events from the ledger.
- `waf_evasion_probe` now attaches `waf_profile`: `BLOCKED_BY_WAF` means the
  application remains undetermined (`safe: false`), never "not vulnerable".

### Layer-2 defensive pack (`lasr defensive-pack`)

Confirmed findings with a `replay_request` become candidate detection
patterns (method, path, distinctive query/body tokens). A candidate must
match its own source request, and findings later downgraded by
`finding.reviewed` are excluded; held findings upgraded via
`hunt.finding_upgraded` are included. `lasr defensive-pack --db lasr.db
[--run-id ID] --traffic-file legit.json [--out pack.json]
[--include-patterns]` replays each candidate offline against
operator-supplied legitimate traffic (`[{method, url, headers, body,
label}]`) and emits a rule only when validation is `pass_zero_fp`: zero
matches on legitimate traffic. Candidates with a false positive
(`reject_fp`), unverifiable recorded bodies (`unverifiable`), or no
validation traffic (`no_traffic`) are reported in the pack summary but
emit no rule. By default the exported pack keeps metadata and a
`pattern_sha256` digest only, because raw query/body/header values can carry
secrets; pass `--include-patterns` with sanitized traffic to emit full
`match` rules. False-positive labels fall back to `traffic[i]` instead of
leaking URLs. Each build appends a `defensive.pack_built` event and writes
the pack with mode 600. The team run summary carries a `defensive` block
with candidate counts (hunts capture no legitimate traffic by default, so
candidates report `no_traffic` until validated offline). Honest limit:
matching is exact method/path/token matching, not a WAF engine; rules are
operator-reviewed candidates, and LASR does not deploy them.

### Output choke point: nonce framing, spill, secret hygiene

Every tool result passes one output choke point before it reaches the
model, the event store, or a spill file. Operator secret values (env vars
ending in `_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD`, `_CREDENTIAL`, plus
`LASR_LLM_API_KEY`) are redacted from results, event payloads, evidence
blobs, spill files, and finalized reports. Values of at least four
characters are redacted; values shorter than eight characters match only on
token boundaries so common words inside identifiers are preserved. Values
shorter than four characters and common literals (`true`, `false`, `null`,
`none`, `undefined`) are skipped, with a `RuntimeWarning` for the former.

Untrusted tool results (http, shell, file, browser, codemode stdout) are
wrapped in a frame with a fresh random nonce per result:

```
[untrusted tool result: nonce=<16 hex> tool=http_request]
...target-controlled content...
[end untrusted tool result: nonce=<16 hex>]
```

The nonce is generated after the content exists, so target content cannot
forge the closing tag. Context compaction truncates the inner content
while keeping the opening and closing tags and the same nonce. Results
larger than 8,000 serialized characters are also spilled to
`<workspace>/spill/<tool>-<sha>.json` (directory mode 700, file mode 600)
and the result carries `_spill` with path, SHA-256, and byte length.

### Browser tool (Camoufox)

The browser tool uses Camoufox, an anti-detect Firefox, because plain
Playwright Chromium gets flagged by Turnstile/hCaptcha-style fingerprint
checks; plain Playwright is intentionally not used. It is an optional
extra, core LASR stays stdlib-only:

```bash
pip install 'lasr-prototype[browser]'
camoufox fetch        # downloads the Camoufox browser binary
```

One Camoufox instance and one persistent browser context per run
(profile in the run workspace), shared by all workers: never one browser
per agent. Inside it is a flexible tab pool (cap `--max-browser-tabs`,
default 8, to bound RAM): a worker reuses its current tab by default and
may `new_tab` / `close_tab` / `list_tabs`, passing `tab_id` to act on a
specific tab. Cookies, session, the identification header, and the scope
guard are shared across every tab, so an authenticated session carries
across workers. Humanize is on by default (`LASR_BROWSER_HUMANIZE=0`
disables), headless by default (`LASR_BROWSER_HEADLESS=0` shows the
window). Actions: `goto`, `click`, `fill`, `press`, `text`, `links`,
`forms`, `eval`, `screenshot`, `new_tab`, `close_tab`, `list_tabs`,
`network` (screenshots land in the workspace and the evidence store).
Navigation out of scope is blocked on every tab, and a crashed tab is
recreated transparently on the next action. If Camoufox or its browser
binary is missing, the tool returns a structured `browser_unavailable`
error with install steps and the run continues without it.

Request/response metadata is recorded through Camoufox page events
(`page.on("request")` / `page.on("response")`), with no TLS MITM. After
each action the drained records are bounded (200 per drain, 500 kept in
memory, caps on URL, header count/value, and post data), secret headers
and operator env secrets are redacted, the records are stored as a JSON
evidence blob, and `browser.network` is appended; the action result
carries `network: {count, evidence_sha256}`. `network(limit=...)` returns
recent bounded records. Honest limit: the recorder captures request and
response metadata plus headers and post data as exposed by the page, not
response bodies, and it is only active with the Camoufox backend.

### Codemode (`execute_code`, default on)

Workers can write a short Python script that calls LASR tools as
functions (`http_request`, `read_file`, `write_file`, `record_finding`,
`add_note`, `search_trace`, `browser`) and prints only a summary, instead of one tool
call per LLM turn. Scripts may import only the allowlisted stdlib modules
(`math`, `json`, `re`, `collections`, `itertools`, `statistics`,
`urllib.parse`, `base64`, `hashlib`, `datetime`, `time`). The script runs in a child process and every inner
call is forwarded back to the parent, which executes it through the
same `ToolExecutor.execute` path as a normal tool call: scope allowlist,
identification header, counterdeception scanning, evidence recording,
and budgets apply unchanged, and each inner call spends tool budget
(global and per intent). Shell is not exposed inside scripts in v1.
Limits: 20,000 char scripts, 50 inner calls per script
(`--codemode-max-inner-calls`), 120s default timeout (max 300), 4,000
char stdout back to the model with the full output in an evidence blob.
Script stdout is treated as untrusted target content and scanned like
any tool result. `--codemode off` (or `LASR_CODEMODE=off`) removes the
tool and is the baseline path. Honest limit: AST checks, restricted
builtins, and POSIX resource limits are defense in depth, not a sandbox;
scripts run with operator privileges, the same trust level as the shell
tool today.

Measured locally against a loopback lab (20 path enumeration, 2 KB
bodies): baseline tool results entering context totalled 49,140 chars
over 20 turns; one codemode script doing the same 20 requests returned
a 381 char summary, a 99.2 percent context reduction with identical
tool-call spend. Script quality decides real-world savings; a script
that errors repeatedly can waste the turns it saves.

### v0.7.0 harness MCP & deterministic verification engines

External MCP hosts (OpenCode, Claude Code, Antigravity, Muse) can drive
LASR directly via `lasr harness mcp --db lasr.db [--toolset core|recon|authz|browser|web|full]`
(59 MCP tools over stdlib stdio JSON-RPC, with `--toolset core|recon|authz|browser|web|full`
or `LASR_HARNESS_TOOLSET` for schema scoping; see
[docs/harness.md](docs/harness.md)). `observe_http` supports all 7 HTTP
methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`),
JSON/raw/base64/`multipart` request bodies, persistent mode-0600 actor
sessions with optional auto-refresh (`refresh_spec`), cryptographic
`auth_fingerprints`, and opt-in `tls_impersonate` via `curl_cffi`, while
`record_finding` computes `proof_level` deterministically from EventStore
provenance.

Standalone CLI commands for the v0.7.0 verification and workflow engines:

- `lasr harness ...` — external-agent harness CLI & 59-tool MCP server
  (`create-run [--allow-subdomains]`, `add-intent`, `claim`, `release-claim`,
  `heartbeat`, `observe-http`, `record-evidence`, `complete-intent`,
  `validate-result`, `submit-result`, `reopen [--force]`, `record-finding`,
  `status [--summary]`, `coverage`, `list-runs`, `get-evidence`,
  `export-report`, `export-bundle`, `mcp`). `lasr sessions import-cookies`
  imports cookies from a Firefox/Camoufox profile `cookies.sqlite`; `lasr imap
  verify --folders` / `--include-spam` searches non-INBOX folders for relayed
  verification mail; `lasr skills sync` installs/refreshes the bundled
  host-agent prompts (`~/.agents/skills/lasr-hunter`, Claude Code, OpenCode,
  LASR driver) so agents see the current payload/knowledge arsenal. Captcha lanes:
  `lasr captcha detect|mint|probe|solve-audio|grid` — reCAPTCHA tokens, audio
  challenge and the offline image-grid lane (`captcha grid` slices a challenge image
  into tiles and returns click coordinates; plug an offline classifier with
  `--solver-cmd`). `observe_browser(action='solve')` clears a browser WAF challenge and
  syncs the clearance cookies into the named harness session jar for `observe_http`.
- `lasr campaign` — ROI-ranked multi-host campaign orchestration, Burp/H1
  scope import, launch groups, and worker templates
- `lasr replay-matrix` — HAR, Burp XML, cURL, and Playwright
  `storageState` ingestion with cross-actor authorization replay and
  soft-200/SPA filtering
- `lasr diff-oracle` — dynamic-noise normalization and cross-actor
  semantic response comparison
- `lasr race-check` — synchronized HTTP/1.1 last-byte barrier and HTTP/2
  single-packet multiplexed concurrency verification
- `lasr workflow-check` — multi-step state-machine workflow checks
  (`normal`, `skip_step`, `replay_step`, `reorder_steps`,
  `cross_actor_step`) with invariant assertions
- `lasr auth-audit` — JWT, OAuth2/OIDC authorize URL, cookie flags, CSRF
  entropy/uniqueness, and live in-scope CORS credential-reflection checks
- `lasr graphql-audit` / `lasr cache-audit` — benign in-scope GraphQL
  configuration checks (introspection, field suggestions, batching,
  aliases, GET queries) and shared-cache / unkeyed forwarding-header
  auditing
- `lasr ws-observe` — scope-checked RFC 6455 `ws://`/`wss://` WebSocket
  handshake and bounded frame observation
- `lasr surface-diff` — surface snapshot differential prioritization and
  second-order `lasrmk_<hex>` marker tracking
- `lasr triage` / `lasr poc-package` — deterministic finding quality
  gate, CVSS v3.1 scorer, chain correlation, and triager-ready sanitized
  dual-actor `curl` + Python replay PoC packages
- `lasr access-graph` / `lasr research` — access-mode & ownership graph
  projection and local-first research over bundled 1,015-item packs (13 packs) with
  optional SSRF-safe advisory lookup

## 05 / Run locally

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,codegraph]"
pytest
python -m lasr.release_gate
lasr demo --db ./lasr-demo.db --token-budget 450
lasr benchmark
lasr quickstart --demo
lasr safety-demo --db ./lasr-safety-demo.db
lasr safety-lab --port 8766
lasr sessions list --db ./lasr-safety-demo.db
lasr dashboard --db ./lasr-demo.db --port 8787
lasr sec-ace surface --codemode --out ./sec-ace-surface.json
lasr sec-ace report --db ./lasr-demo.db --run-id RUN_ID --out ./sec-ace-report.json
python scripts/soak_lasr.py --iterations 500 --dashboard-requests 12
python scripts/soak_lasr.py --iterations 500 --tool-calls 20 --evidence-key soak-key
```

`lasr sec-ace` exports the offline adapter surface and summarizes local
retrieval traces plus operator-supplied defensive grader results. It does
not vendor or invoke the official Sec-ACE harness and does not claim an
official benchmark score; the exported JSON records
`official_harness_vendored: false` and `official_score_claimed: false`.
The separate external GHSA smoke and official grading are recorded in
[docs/benchmarks/sec-ace.md](docs/benchmarks/sec-ace.md).

The soak harness prints one JSON summary (events, evidence, budgets,
snapshots, graph, dashboard/tool errors, RSS growth, DB/WAL bytes, chain
verification) and exits nonzero on integrity errors or configured
`--max-rss-growth-mb` / `--max-db-mb` / `--max-wal-mb` breaches. Longer
local runs use larger `--iterations` values; no long multi-hour soak is
run in CI.

Windows PowerShell: activate with `.\.venv\Scripts\Activate.ps1` after creating the virtual environment. Private JSON export requires POSIX permissions.

Optional tokenizer and embedding dependencies:

```bash
python -m pip install -e ".[tokenizers,embeddings]"
```

The default runtime tokenizer remains the honest `char/4-approx` heuristic (`CharacterHeuristicTokenizer`, `exact = false`). Exact tokenizers are opt-in through `--tokenizer` or `LASR_TOKENIZER` (`tiktoken:<name>`, `transformers:<name>`, or `auto`); explicit specs fail loudly when dependencies are unavailable, while `auto` falls back to `char/4-approx` and labels the fallback reason. `UsageTracker` records the pre-call estimate and the delta against provider-reported usage in the usage ledger metadata, and exposes a `token_accounting` status in run diagnostics, status JSON, and `lasr usage`. See [docs/runtime-context.md](docs/runtime-context.md) for the runtime context wiring, [docs/benchmarks/p6-synthetic.md](docs/benchmarks/p6-synthetic.md) for the synthetic offline P6 measurement, and the optional-component list.

## 06 / Inspect a report

Open [ui/report-reader.html](ui/report-reader.html) from a local checkout in your browser, then select a finalized JSON report. The reader uses no remote assets or network requests. It is read-only and does not verify report digests.

For an offline output-digest check, use the Python inspector:

```python
from pathlib import Path
from lasr.report_inspection import inspect_finalized_report

result = inspect_finalized_report(Path("report.json").read_bytes())
print(result.output_digest_matches)
```

A matching digest is not authentication or proof that redaction is complete. Original evidence is preserved; redaction is applied only at explicit finalization. Keep evidence and reports private and review them before sharing.

Apache-2.0 · [LICENSE](LICENSE)

