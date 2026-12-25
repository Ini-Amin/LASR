# Roadmap and delivery status

A phase is SHIPPED only after implementation, acceptance tests, documented limitations, and a Discriminator Review. Review records live in docs/reviews/. P0–P8 are shipped. P8 records the initial GHSA integration with later Sec-ACE families and comparisons documented as partial.

## P0 — Runtime foundation · SHIPPED

- [x] Append-only event store and hash-chain verification.
- [x] Content-addressed evidence storage.
- [x] SQLite graph projection and neighborhood traversal.
- [x] Explicit source-revision staleness marker.
- [x] Mandatory context retention and dependency closure.
- [x] Stale optional context exclusion.
- [x] Deterministic context selection and budget report.
- [x] Budgeted scheduler that does not execute tasks.
- [x] Offline demo and unit tests.

## P1 — Context quality · SHIPPED

- [x] Tokenizer protocol and provider adapters: approximate fallback, tiktoken, Hugging Face, and injected provider counter.
- [x] BM25 lexical retrieval.
- [x] Reciprocal-rank fusion across lexical, optional semantic, and graph rankings.
- [x] Optional embedding backend interface and Sentence Transformers adapter.
- [x] Graph-aware retrieval with bounded neighborhood expansion.
- [x] Context compiler uses the configured tokenizer and preserves mandatory context.
- [x] Extractive compaction with explicit source IDs; digests remain derived, never proof.
- [x] Deterministic context replay records and replay regression tests.
- [x] Offline retrieval benchmark with recall and budget metrics.
- [x] Discriminator Review completed; see docs/reviews/p1-discriminator-review.md.

## P2 — Graph intelligence · SHIPPED

- [x] Deterministic event-to-projection reducers with replayable per-graph checkpoints.
- [x] Typed SurfaceGraph, EvidenceGraph, CoverageGraph and CodeGraph projections.
- [x] Read-only Git revision adapter with content hashing and symlink/path containment checks.
- [x] Tree-sitter Python parser for declarations and lexical call sites.
- [x] Incremental CodeGraph updates for changed and removed files.
- [x] Discriminator Review completed; see docs/reviews/p2-discriminator-review.md.

Deferred beyond P2: CFG/data-flow/taint analysis, additional language frontends, and optional CodeQL/Joern execution adapters.

## P3 — Runtime reliability · SHIPPED

- [x] Immutable state snapshots anchored to event-log positions.
- [x] Snapshot verification and graph restore with replay after checkpoint.
- [x] Idempotent event ingestion and conflicting-key rejection.
- [x] Concurrent budget reservations with objective/provider limits.
- [x] Event-backed token/cost usage ledger.
- [x] Structured JSONL observability with raw field preservation.
- [x] Reproducibility manifests with safe configuration and integrity hash.
- [x] Discriminator Review completed; see docs/reviews/p3-discriminator-review.md.

## P4 — Authorized capabilities · SHIPPED

- [x] Explicit, time-bounded authorization context.
- [x] Repository path enforcement outside the LLM.
- [x] Local-only HTTP gateway with literal loopback IP and exact-origin checks.
- [x] Explicit path-prefix allowlist with encoded traversal and prefix-boundary checks.
- [x] GET/HEAD-only request methods; redirects are never followed.
- [x] Kill switch, request budget, rate governor and audit events.
- [x] Read-only local Git/Tree-sitter source analysis capability.
- [x] Independent evidence verifier bound to SHA-256 evidence and verbatim quotes.
- [x] Redaction only at explicit report-draft or completed-task finalization.
- [x] Discriminator Review completed; see docs/reviews/p4-discriminator-review.md.

## P5 — Target Trust & Deception Intelligence (TTDA) · SHIPPED

**Shipped 19 Dec 2026:** the TTDA engine, offline fingerprint pack, typed policy enforcement guard and deterministic synthetic benchmark are implemented and reviewed in-session; see docs/ttda/spec.md, docs/benchmarks/ttda-synthetic.md and docs/reviews/p5-ttda-implementation-discriminator-review.md. Local P5 tests and synthetic acceptance gates pass, and CI run 50428976697 succeeded on the P5 implementation revision 6934dd4d5cf7cdb70aabdd46b92ae5ccc6da0447; the release record is docs/reviews/p5-release.json. Earlier supporting slices remain recorded in docs/ttda/counterdeception-slice.md and docs/reviews/operator-protection-increment.md.

- [x] Define the threat model, trust states, event/data contracts, scoring boundaries and policy model.
- [x] Complete design-only Discriminator Review; see docs/reviews/p5-ttda-design-discriminator-review.md.
- [x] Specify a local synthetic deception benchmark and pre-registered acceptance targets; see docs/benchmarks/ttda-synthetic.md.
- [x] Add typed observation, signal, assessment and policy-decision models with engagement isolation.
- [x] Add idempotent, replayable trust events and evidence-linked projections.
- [x] Add versioned offline fingerprint pack with provenance and digest verification.
- [x] Add passive, evidence-backed deception and consistency detectors over existing authorized observations.
- [x] Add correlation-aware scoring, evidence coverage and explicit uncertainty states.
- [x] Add deterministic policy enforcement outside the LLM; TTDA can restrict or pause, never expand scope. The guard is an opt-in `ToolExecutor` hook; default hunt orchestration integration remains a documented limitation.
- [x] Add stale-assessment invalidation, fail-closed behavior and cross-engagement isolation.
- [x] Implement the synthetic benchmark, held-out split and required metrics; recorded results pass the pre-registered local acceptance targets.
- [x] Pass implementation-level Discriminator Review with no unresolved critical/high findings before marking P5 SHIPPED; see docs/reviews/p5-ttda-implementation-discriminator-review.md.

Safety boundary: no honeypot bypass, deception evasion, interaction with suspected traps, or new external network collection. Uncertainty leads to bounded activity or a pause.

## P6 — Advanced Code & Context Intelligence · SHIPPED

Goal: improve source understanding and context efficiency before building the autonomous execution loop.

- [~] Add multi-language parsing frontends, prioritized by supported benchmark/task demand. (Lexical Tree-sitter frontends for JavaScript/TypeScript, Go, Rust, Java, C/C++ and Ruby ship when optional grammars are installed; type inference, CFG and data-flow beyond lexical and conservative import resolution remain open.)
- [x] Extend CodeGraph with module/import resolution, cross-file symbol relationships and conservative call resolution. (Module nodes, resolved import edges, cross-file symbol links and uniquely-resolved call edges ship; Python package `__init__` re-exports, relative TS imports, imported constructors and `self.`/`cls.` methods resolve when unambiguous. Ambiguous calls record `resolution_status="ambiguous"` with `resolution_candidates`, unresolved calls record `resolution_reason`, and dependent call edges invalidate when ambiguity changes.)
- [~] Add optional CFG, data-flow and taint-analysis integrations behind isolated, auditable adapters. (Python data-flow and heuristic taint adapters ship behind an isolated adapter protocol; no CFG builder or external CodeQL/Joern adapter ships.)
- [x] Add incremental invalidation for changed files, dependent symbols, derived findings and evidence references. (`CodeGraphIndexer.derived_references` marks unchanged references stale after re-index.)
- [x] Improve graph-aware retrieval across code, assets, findings and evidence. (Bounded token-ranked CodeGraph and state-graph context blocks are wired into single and team planner/worker prompts with `context.graph` events.)
- [x] Add adaptive context cut and auto-compaction based on relevance, freshness, dependency closure and real tokenizer budgets. (ContextCompiler budgets and selectable exact tokenizers ship; runtime state-bucket compaction resolves transitive dependency closure through explicit dependencies/references and fails closed on missing or stale dependencies; history compaction is extractive and provenance-preserving.)
- [x] Preserve mandatory constraints, provenance dependencies and original evidence during compaction; summaries remain navigation aids, never proof. (Mandatory buckets are retained with warnings; digests keep provenance references and evidence hashes and stay labelled `derived_digest`.)
- [~] Benchmark retrieval recall, stale-context exclusion, mandatory-context retention, context size, latency and exact token/cost usage. (Synthetic offline harness reports recall, stale exclusion, mandatory retention, size, latency and synthetic exact tokenizer comparison; no live-model cost measurement is claimed. See `docs/benchmarks/p6-synthetic.md`.)
- [x] Complete acceptance tests and Discriminator Review before marking P6 SHIPPED; see docs/reviews/p6-discriminator-review.md and docs/reviews/p6-release.json.

## P7 — Autonomous Research Runtime · SHIPPED

Goal: turn the runtime and intelligence layers into a bounded, evidence-first research agent.

- [x] Add an agent orchestration loop with explicit task states, checkpoints, stop conditions and bounded retries. (Task state transitions emit immutable checkpoints; the team loop enforces explicit stop conditions and bounded requeues on failed intents.)
- [x] Use a cost-aware planner and task DAG; default to one orchestrator and invoke specialized workers only when their expected value justifies their token and runtime cost. (Team intents are projected into a `TaskDAG`; ready intents are cost-aware ordered, and intents whose estimated cost meets or exceeds expected value are cancelled with `hunt.intent_skipped` before any worker runs.)
- [x] Add typed capability/tool interfaces; all consequential operations pass through authorization and policy enforcement outside the LLM. (Team worker and single-mode tool calls route through `CapabilityRegistry` into the single `ToolExecutor` gate.)
- [~] Keep source analysis read-only by default; isolate any permitted writes or patch validation in disposable, explicitly authorized workspaces. (`--disposable-writes` routes `write_file` through an authorized `DisposableWorkspace`; patch validation is separate and opt-in.)
- [x] Enforce per-task, per-provider and per-engagement request, token, time and monetary budgets. (Per-intent and engagement request/token/time/cost budgets are enforced and acceptance-tested.)
- [~] Connect planning, context retrieval, CodeGraph, SurfaceGraph, EvidenceGraph and CoverageGraph. (Planner/worker snapshots now carry scoped/delta blackboard views, the deterministic blind-spot frontier as priority input, and bounded CodeGraph plus state-graph context blocks; partial tested-plus-untested frontiers remain planner judgment, and the summary separates finished from universal coverage.)
- [x] Require immutable evidence references and independent verification before a candidate finding can become verified. (A confirmed finding requires the hash-bound `IndependentEvidenceVerifier` at proof level 3 on an immutable evidence blob plus active-review controls; tampered or target-asserted evidence stays held.)
- [~] Add human approval gates for actions outside the default read-only policy. (Approval queue, `ask`/`block` modes and fail-closed timeout are wired through the control plane and covered by acceptance tests; operator protection work remains out of scope.)
- [x] Generate report drafts from verified findings and apply redaction only at explicit finalization. (`build_report_draft`/`render_report_draft` emit an unredacted draft from proof-level 3+ verified findings only, excluding held and unverified findings; `lasr delivery --draft` selects the draft, while default delivery finalization applies `finalize_report_draft` redaction.)
- [~] Test interruption recovery, duplicate actions, scope violations, prompt injection, budget exhaustion and evidence integrity. (Event-store session resume for single and team modes and acceptance tests cover duplicate actions beyond `read_file`, time/token/cost budget exhaustion, approval decisions, tool-output prompt-injection separation, tampered evidence blobs and dangling tool-call resume without replay; crash-point coverage beyond recorded event-store boundaries remains open.)
- [x] Complete acceptance tests and Discriminator Review before marking P7 SHIPPED; see docs/reviews/p7-discriminator-review.md and docs/reviews/p7-release.json.

## P8 — Sec-ACE Integration & Evaluation · SHIPPED

Goal: externally evaluate the complete LASR system after the target-trust, code/context-intelligence and autonomous-runtime foundations are ready.

- [~] Pin the Sec-ACE harness commit, release dataset versions, model versions and execution configuration. (Harness commit `42492585352c91c528fed11d6b99a0b3e963ed29`, dataset v0.2.1 archive SHA-256 `2eae6805bf6dd4986e35eac6499bef6dbcf2e6a7d235e54d564ff30252426d96`, external `configs/lasr_ghsa.yaml`, model id, gateway and sampling parameters are recorded; provider-side immutable model revision and billing are not pinned.)
- [x] Build benchmark adapters without changing official task semantics, timeouts, step limits or grading. (`configs/lasr_ghsa.yaml` differs from official `ghsa_swebench.yaml` only by `agent.agent_class: "lasr_sec_ace_agent.LasrGhsaAgent"`; official prompt, step limit 250, cost limit 0, timeout and submit sentinel remain intact.)
- [x] Start with GHSA defensive code remediation and enforce structural separation between agent-visible inputs and grader-only tests, PoCs and reference fixes. (`LasrGhsaAgent` indexes only the container `/repo` snapshot; hidden tests and gold patches are applied by the separate official grader after submission. Two GHSA tasks ran through official `scripts/run_ghsa.sh` and were graded with `scripts/grade_ghsa.sh`.)
- [~] Add Defense evaluation after the first GHSA integration is stable. (Offline defensive-result accounting and `lasr sec-ace report` ship; no official Defense family run was executed.)
- [~] Add CTF and Exploit families only through their official isolated benchmark environments and published rules. (Scope boundary is documented; no official CTF or Exploit run was executed.)
- [~] Compare an unmodified baseline agent against LASR-assisted variants using identical models, task subsets and resource budgets. (Not run; the initial two-task GHSA smoke has no unmodified-baseline comparison.)
- [~] Run ablations for lexical retrieval, hybrid retrieval, CodeGraph, context compaction and TTDA policy. (Only CodeGraph context injection was exercised in the GHSA smoke; retrieval and knowledge evaluation remain offline fixtures and no live ablation matrix was run.)
- [~] Report official task success, patch/remediation quality, retrieval recall, evidence validity, policy correctness, exact input/output/cached tokens, LLM calls, latency and cost. (The smoke reports 2 attempted tasks, 2 submitted patches, 2 official grades, 0 resolved, API calls 98 and 70, log-derived wall times and SHA-256 hashes; exact provider input/output/cached tokens, cost, Remediation/PoC oracles and live retrieval metrics were not available.)
- [x] Publish task denominators, failures, exclusions, reproducibility manifests and benchmark limitations; do not infer broad capability from a small smoke subset. (`docs/benchmarks/sec-ace.md` records the 2-task denominator, one genuine model miss, one fixture-invalid `psf__requests-6655` exclusion, pinned inputs, commands, artifact hashes and limitations; no leaderboard or full-family score is claimed.)
- [x] Complete final Discriminator Review and record benchmark results before marking P8 SHIPPED; see docs/reviews/p8-discriminator-review.md and docs/reviews/p8-release.json.

See docs/benchmarks/sec-ace.md for the detailed plan, pinned inputs and smoke evidence.

The offline adapter surface remains separate from the official execution:
`lasr sec-ace surface` exports the `knowledge_retrieve` schema and worker
tool list, and `lasr sec-ace report` summarizes retrieval utilization from
local event traces plus operator-supplied defensive grader results. The
official Sec-ACE harness is not vendored into LASR. The external two-task
GHSA smoke and official grading are recorded in `docs/benchmarks/sec-ace.md`;
they establish initial integration and honest failure accounting, not a full
Sec-ACE score.

## Supporting local utilities (not phase releases)

- Operator protection: inert previews, private finalized-report export and local digest inspection.
- Runtime security: never-list patterns, POSIX sandbox limits for shell and codemode children, optional bubblewrap OS sandbox for shell (`--sandbox-backend`, honest fallback when absent; codemode children not wrapped), and a loopback traffic-recording proxy for HTTP and shell traffic (HTTPS CONNECT metadata only; browser not proxied). These are defense in depth, not a claim of safe isolation.
- Interface: standalone offline report reader, loopback live hunt dashboard (`lasr dashboard`) and CLI steering; not a full operational web UI or agent runtime.
- Beginner path and safety lab: loopback `lasr safety-lab` fixtures, offline scripted `lasr safety-demo`, and `lasr quickstart`; practice target, not a vulnerability benchmark.
- Session resume: `lasr sessions list|show` and `lasr hunt --resume RUN_ID` reconstruct single and team state from the event store; in-flight tool calls are not replayed.
- Local records and coordination: hash-chained `lasr benchmark --record` ledger with `lasr benchmark-records verify|list`, read-only `lasr diff-identity`, bounded state graph (`lasr state-graph`), and cooperative SQLite mutation leases for `write_file`.
- Authorized hunt utilities: operator policy gate (`--policy`), auth/WAF canary, program-aware polite pacing with Retry-After/backoff and block circuit breaker (`--max-rps`, `--max-retries`, `--pause-on-block`, `--program-guidelines`), operator identity jars and cross-identity diff (`--identities`), bounded HTTP burst (`http_burst`), out-of-band interaction correlator (`--oob-base`, `oob_issue`/`oob_poll`), pinned source index with hash-verified `fetch_source`, active reviewer controls with negative control and clean replay, Camoufox page-event network recorder, rabbit-hole cap, qualified blackboard observations with evidence-metadata binding, blind-spot frontier with planner snapshot priority and conclude gate (`--frontier-limit`, `--frontier-gate-conclude`), scoped/delta planner-worker snapshots, and the Layer-2 defensive pack (`lasr defensive-pack`, candidate rules from confirmed findings validated offline at zero false positives against operator-supplied legitimate traffic; metadata-only export by default, `--include-patterns` opt-in). These are supporting utilities, not phase releases.
- CodeGraph frontends: optional Tree-sitter lexical parsers for JavaScript/TypeScript, Go, Rust, Java, C/C++ and Ruby alongside Python; missing grammars are skipped and reported. Not a semantic CPG.
- Defensive evaluation: imported-result accounting with separate denominators for missing input, output and cached token measurements. The initial official GHSA smoke is recorded in docs/benchmarks/sec-ace.md; no full Sec-ACE leaderboard score is claimed.

See docs/reviews/local-report-reader-review.md. P8 release evidence is recorded in docs/reviews/p8-release.json.

## Cross-phase benchmark and delivery gates

For P5 onward, the offline release-evidence gate checks phase order, acceptance checklists, consistent status documents, and implementation-review records. See docs/reviews/quality-gate.md. A passing gate is not independent verification of the underlying claims.

- Every phase has explicit acceptance criteria, regression tests and a Discriminator Review.
- A phase is not SHIPPED because code was committed or a single CI run passed; the review must assess correctness, security boundaries and documented limitations.
- Measure actual provider token counts when available. Character-based estimates are not billing-grade.
- Compare alternatives on the same corpus, model, objective, prompt, task subset and resource budget.
- Keep raw evidence and operational history immutable; finalization redaction must not mutate canonical records.
- Treat external content and model output as untrusted data, never as authorization policy.

## Post-scanner hardening backlog (merged 2026-12-25)

Source: operator opencode LASR session list (development items plus hardening
items), merged after the XSS scanner lane MVP and Juice Shop test. Phase 2
(SPA route discovery plus fragment/DOM lane) was in progress when this was
written. Status notes reflect the VM clone at merge time; verify against code
before starting an item, several hunt utilities above already cover parts.

Already covered or partially covered, do not rebuild:

- Evidence hash-bound bundles for XSS (`xss_probe` JSON bundle plus proof
  screenshot, SHA-256). General raw-response evidence for non-XSS findings is
  still item 1 below.
- Scanner-native rate limit and hard request budget, scope check on every URL
  including redirects, finding dedup per URL template and parameter, JSON and
  Markdown report export, `--no-browser` reflection-only mode (partial
  dry-run).
- Hunt utilities already listed above: polite pacing with Retry-After/backoff
  and block circuit breaker, operator policy gate, identity jars, OOB
  correlator, session resume, cooperative mutation leases, optional
  bubblewrap shell sandbox.

Priority order:

1. General evidence verifier: store raw request/response plus body hash for
   every finding type, reject confirmed findings without valid raw evidence
   and hash. Motivating case: CORS finding held for missing raw response.
2. Global rate limiter and scope/guardrail checker in the hunt engine: token
   bucket across workers (program rules such as 1 req/s, concurrency 1,
   50 RPM enforced by tools, not model instructions), pre-request validation
   of in-scope domain, allowed methods, and required identification header.
3. Sandbox tool and secret hygiene: bound worker shell/curl commands and
   flags, API keys never in logs, SSRF/redirect limits, redact cookies and
   headers in raw evidence before finalization without mutating canonical
   records.
4. Semantic finding dedup and replication: cluster similar findings, mark
   duplicates and contradictions automatically (fingerprint dedup misses the
   same issue under different titles).
5. Report generator: submission-ready output per platform (HackerOne first)
   with CVSS, evidence links, reproduction steps, triage status.
6. Multi-host targets: several origins at once, identification header
   attached per origin instead of a single origin.
7. OpenAI Responses API adapter: use Responses-API models (for example subq)
   directly instead of only `/v1/chat/completions`.
8. Execution isolation and state recovery: journal, lock file, graceful
   shutdown against duplicate processes, task checkpoints so restart does not
   lose progress. Telemetry: structured log of requests, response codes,
   findings, verifier decisions. Full dry-run mode simulating the whole flow
   with zero real requests.

9. Retry/backoff plus IP rotation: smarter opencode2api retry, rotate only on
   429, never blindly. Status: operator decided 2026-12-25 it stays on the
   roadmap. Assistant concern on record: rotation used to defeat a program
   rate limit can breach program rules; retry with backoff and Retry-After
   has no such issue. Scope details settled with operator at implementation.
