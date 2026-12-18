# Repo scan — chu0119/Pojun

| Field | Value |
|---|---|
| Repo URL | https://github.com/chu0119/Pojun |
| Commit SHA | `6327c8cb7b965b5865b6ac340da2bbb9f507bbfd` |
| Commit date | 2026-12-18T13:38:26+08:00 |
| License | AGPL-3.0 (`LICENSE`) |
| scanned_at | 2026-12-18 |
| Language / size | Go; 1,716 files, ~94 MB working tree. Go 951, TSX 188, Markdown 160, PNG 133, JSON 70, TS 58. |
| Tests | Extensive Go tests beside sources (199 files in `agent/` alone, incl. `blackboard_test.go`, `coverage_matrix_test.go`, `intent_round_cap_test.go`); not run |
| Scan checkout | `/home/amen/Downloads/opencodejb/repo-scan-clones/Pojun` (shallow clone, read-only scan, no repo code executed) |

Scope of scan: static structural and keyword review of `agent/` (blackboard, BM25, coverage, prompts, routing), `c2/`, `egress/`, `db/`, docs and config. Search terms included `waf, cloudflare, canary, owasp, cwe, taxonomy, frontier, honeypot, deception, blackboard, bm25, coverage, compaction`.

## Architecture summary

- **Go monorepo red-team platform.** `agent/` (199 files: orchestration core), `c2/` (command-and-control), `egress/` + `egress-guard` (network egress policy sidecars), `db/`, `cmd/`, web frontend (TSX), hardened/macos/windows/bench compose variants.
- **Blackboard-centered agent** (`agent/blackboard.go`) with a graph of tasks/facts/findings/hints and a three-layer rendering discipline (below); inheritance tests (`blackboard_inheritance_test.go`) suggest blackboards compose across parent/child tasks.
- **Context economy as a subsystem.** Dedicated files for context-window accounting, compaction backoff/budget/deadlock handling (`compaction*.go`, `context_window_test.go`), cold-graph storage (`coldgraph.go`) and BM25-based tool visibility (`bm25.go`).
- **Coverage machinery.** `coverage_matrix.go` + `goal_coverage.go` (with tests) project tested-vs-gap state; `intent_round_cap_test.go` indicates hard caps on planner rounds; `promptcatalog.go`/`prompt_chain.go` centralize prompt assembly; `rea_skill_routing_test.go` indicates a skill-routing (REA?) selector with tests.

## LASR-relevant findings

### (a) Canary / WAF vendor fingerprinting and blocking-vs-passive detection

No canary mechanism (`canary`: 2 files, incidental). `waf` appears in 24 files concentrated in operator-facing prompt/tool plumbing (`agent/{tools,provider,toollog,retester,finding_workflow,ops_tails}.go` and tests) — i.e. WAF is something the *prompts mention*, not something the runtime detects. There is no vendor fingerprint table and no detected-vs-blocking distinction to borrow; LASR's canary is ahead of this codebase.

### (b) WAF bypass / evasion strategy (authorized testing)

No runtime evasion layer found. The platform's network posture is egress-guarded (`egress/`, compose variants) — controlling *outbound* paths from agent infrastructure — which is the complement of WAF adaptation. Any bypass guidance would be in prompt text, not enforced by the fetch path.

### (c) OWASP Top 10 / CWE taxonomy mapping

`taxonomy`: 0 files. `owasp` (10) and `cwe` (15) hits are prompt/catalog vocabulary. Structured classification energy goes into the **coverage matrix over goals** instead: `goal_coverage.go` tracks which objectives/classes remain uncovered — conceptually LASR's frontier/coverage matrix, but keyed to goals rather than (endpoint × identity × class) cells, and with no OWASP/CWE labeling layer.

### (d) Skills / knowledge-base design

- **Skill routing exists and is tested** (`rea_skill_routing_test.go`, `tool_routing.go`): skills/tools are selected per task intent rather than always exposed. The selector's companion piece is `bm25.go` — a zero-dependency BM25 (Chinese char+bigram / English word tokenization) used to choose *visible tools under a schema budget* by task intent. That directly answers LASR's measured problem (tool schemas ≈ half the prompt): relevance-filtered tool exposure instead of schema compaction alone.
- **Knowledge retrieval** is BM25-over-blackboard/prompts (`promptcatalog.go`), not a pinned-source index with hash verification like LASR's `knowledge.py`. No per-source license/provenance tracking was evident.
- Prompt assembly is catalog-driven (`prompt_chain.go`, `prompt_profile_test.go`, `prompt_tails_test.go` — profile/tail composition with regression tests), a discipline LASR's inline prompt strings lack.

### (e) P5 TTDA / deception / trust

`honeypot` 3–5 files, `deception` 0. Trust machinery present is instead: audit findings flow (`audit_finding.go`), capture/approval gates (`capture*.go`, `capture_approval_test.go`), capability contracts (`capability_contract_test.go`), egress guarding, and usage capture — i.e. *operator-side* accountability and containment, not target-deception detection. LASR's structured honeypot assessment has no counterpart here.

### (f) P6 code / context intelligence

Pojun's context intelligence is about *its own* context budget, and it is sophisticated:

- **Three-layer blackboard rendering** (`blackboard.go` header, v0.4.105/P1-1): `Index` (≤3 KB, always injected: task, goal gaps, frontier counts, hints, terminal lessons, failed directions, coverage gaps) → `Summary` (latest N facts/findings, intent window, coverage digest) → `Raw` (full evidence by id on demand). Two invariants are documented as non-collapsible: human/leader *hints* always enter Index, as do *recent lessons / failed directions* ("don't attack it this way again"); under budget pressure optional sections shrink first, then hint/lesson bodies, finally to bare ids — whole classes are never folded into a summary sentence.
- **Compaction discipline** with backoff, budgets and deadlock tests (`compaction_*.go`) — the failure modes LASR hit in smoke runs (wrap-up starvation) are explicitly engineered against here.
- `coldgraph.go` offloads cold graph state out of the hot prompt.

### (g) P7 autonomous runtime / orchestration

Autopilot loop (`autopilot.go`) over blackboard intents, round caps (`intent_round_cap_test.go`), chat tasks, deferred continuations (`deferred.go`, `continuation*_test.go`), cancellation causes (`cancelcause.go`). The shape — planner intents over a persistent graph with layered snapshots — is the closest architectural cousin to LASR's team loop among the Go repos, with notably more context-budget engineering.

### (h) Other high-value items

- `coverage_matrix.go` + `goal_coverage.go`: goal-level coverage projection separate from the blackboard itself — LASR's frontier already covers the endpoint-level; goal-level rollup is a reporting addition.
- Egress-guard sidecars in compose variants: a deployment-level control (agent infra cannot arbitrarily egress) that complements LASR's in-process scope gate.
- Test density around context behavior (compaction, windows, prompt tails) — the areas where LASR's smoke runs actually failed.

## What to borrow / what not to copy (license)

AGPL-3.0 — **ideas and patterns only; no code or text copying** into LASR without triggering copyleft obligations:

- **Borrow (design):** three-layer snapshot budgets with protected classes (hints/lessons never folded) — maps directly onto LASR's prompt-composition problem measured in smoke4/5; BM25-based per-intent tool visibility to cut schema tokens; prompt-catalog + profile/tail regression tests; goal-coverage rollup for reporting.
- **Do not copy:** any Go source, prompt text, or the C2 subsystem. LASR's stdlib Python scope also excludes the egress-sidecar deployment model.

## Scan limitations

Shallow single-commit clone; `agent/` was sampled at blackboard/BM25/coverage/routing headers and test names — the full 199-file package, frontend, and C2 internals were not exhaustively read. Keyword counts exclude `web/` frontend assets for the code sweep. (A second checkout, `chu0119-Pojun/`, from an earlier clone attempt exists in the same parent dir and was not used.)
