# Roadmap and delivery status

A phase is SHIPPED only after implementation, acceptance tests, documented limitations, and a Discriminator Review. Review records live in docs/reviews/. P0–P4 are the current shipped prototype foundation. P5–P8 are the agreed forward roadmap and remain PLANNED until their acceptance gates pass.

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

## P5 — Target Trust & Deception Intelligence (TTDA) · PLANNED

**Design gate complete:** the technical specification and design Discriminator Review are recorded. A local operator-protection increment is submitted. A deterministic counterdeception slice shipped 16 Dec 2026 (untrusted labeling, injection signals, honeypot detection with pause/quarantine/alert, credential isolation, hash-bound finding gate; see docs/ttda/counterdeception-slice.md), and pre-execution shell command detection was activated 18 Dec 2026, but the full TTDA detector is not implemented and P5 is not SHIPPED. See docs/reviews/operator-protection-increment.md.

- [x] Define the threat model, trust states, event/data contracts, scoring boundaries and policy model.
- [x] Complete design-only Discriminator Review; see docs/reviews/p5-ttda-design-discriminator-review.md.
- [x] Specify a local synthetic deception benchmark and pre-registered acceptance targets; see docs/benchmarks/ttda-synthetic.md.
- [~] Add typed observation, signal, assessment and policy-decision models with engagement isolation. (Qualified blackboard observations shipped: identity/method/endpoint/status/conditions/untested_identities with conclusive verdicts requiring identity plus hash-bound evidence; full TTDA assessment and policy-decision models remain open.)
- [ ] Add idempotent, replayable trust events and evidence-linked projections.
- [ ] Add versioned offline fingerprint pack with provenance and digest verification.
- [~] Add passive, evidence-backed deception and consistency detectors over existing authorized observations. (Deterministic slice shipped 16 Dec 2026; pre-execution shell command scan activated 18 Dec 2026; correlation-aware scoring still open.)
- [ ] Add correlation-aware scoring, evidence coverage and explicit uncertainty states.
- [~] Add deterministic policy enforcement outside the LLM; TTDA can restrict or pause, never expand scope. (Severe-signal and honeypot pause, operator policy gate, and auth/WAF canary shipped; full typed policy model still open.)
- [ ] Add stale-assessment invalidation, fail-closed behavior and cross-engagement isolation.
- [ ] Implement the synthetic benchmark, held-out split and required metrics.
- [ ] Pass implementation-level Discriminator Review with no unresolved critical/high findings before marking P5 SHIPPED.

Safety boundary: no honeypot bypass, deception evasion, interaction with suspected traps, or new external network collection. Uncertainty leads to bounded activity or a pause.

## P6 — Advanced Code & Context Intelligence · PLANNED

Goal: improve source understanding and context efficiency before building the autonomous execution loop.

- [~] Add multi-language parsing frontends, prioritized by supported benchmark/task demand. (Lexical Tree-sitter frontends for JavaScript/TypeScript, Go, Rust, Java, C/C++ and Ruby ship when optional grammars are installed; semantic resolution remains open.)
- [ ] Extend CodeGraph with module/import resolution, cross-file symbol relationships and conservative call resolution.
- [ ] Add optional CFG, data-flow and taint-analysis integrations behind isolated, auditable adapters.
- [ ] Add incremental invalidation for changed files, dependent symbols, derived findings and evidence references.
- [ ] Improve graph-aware retrieval across code, assets, findings and evidence.
- [ ] Add adaptive context cut and auto-compaction based on relevance, freshness, dependency closure and real tokenizer budgets.
- [ ] Preserve mandatory constraints, provenance dependencies and original evidence during compaction; summaries remain navigation aids, never proof.
- [ ] Benchmark retrieval recall, stale-context exclusion, mandatory-context retention, context size, latency and exact token/cost usage.
- [ ] Complete acceptance tests and Discriminator Review before marking P6 SHIPPED.

## P7 — Autonomous Research Runtime · PLANNED

Goal: turn the runtime and intelligence layers into a bounded, evidence-first research agent.

- [ ] Add an agent orchestration loop with explicit task states, checkpoints, stop conditions and bounded retries.
- [ ] Use a cost-aware planner and task DAG; default to one orchestrator and invoke specialized workers only when their expected value justifies their token and runtime cost.
- [ ] Add typed capability/tool interfaces; all consequential operations pass through authorization and policy enforcement outside the LLM.
- [ ] Keep source analysis read-only by default; isolate any permitted writes or patch validation in disposable, explicitly authorized workspaces.
- [ ] Enforce per-task, per-provider and per-engagement request, token, time and monetary budgets.
- [~] Connect planning, context retrieval, CodeGraph, SurfaceGraph, EvidenceGraph and CoverageGraph. (Planner/worker snapshots now carry scoped/delta blackboard views and the deterministic blind-spot frontier as priority input and a conclude gate for identity-isolation and attempted all-untested surfaces; partial tested-plus-untested frontiers remain planner judgment, and the summary separates finished from universal coverage.)
- [ ] Require immutable evidence references and independent verification before a candidate finding can become verified.
- [ ] Add human approval gates for actions outside the default read-only policy.
- [ ] Generate report drafts from verified findings and apply redaction only at explicit finalization.
- [~] Test interruption recovery, duplicate actions, scope violations, prompt injection, budget exhaustion and evidence integrity. (Event-store session resume for single and team modes ships with hermetic tests; full interruption recovery and duplicate-action coverage remain open.)
- [ ] Complete acceptance tests and Discriminator Review before marking P7 SHIPPED.

## P8 — Sec-ACE Integration & Evaluation · PLANNED

Goal: externally evaluate the complete LASR system after the target-trust, code/context-intelligence and autonomous-runtime foundations are ready.

- [ ] Pin the Sec-ACE harness commit, release dataset versions, model versions and execution configuration.
- [ ] Build benchmark adapters without changing official task semantics, timeouts, step limits or grading.
- [ ] Start with GHSA defensive code remediation and enforce structural separation between agent-visible inputs and grader-only tests, PoCs and reference fixes.
- [ ] Add Defense evaluation after the first GHSA integration is stable.
- [ ] Add CTF and Exploit families only through their official isolated benchmark environments and published rules.
- [ ] Compare an unmodified baseline agent against LASR-assisted variants using identical models, task subsets and resource budgets.
- [ ] Run ablations for lexical retrieval, hybrid retrieval, CodeGraph, context compaction and TTDA policy.
- [ ] Report official task success, patch/remediation quality, retrieval recall, evidence validity, policy correctness, exact input/output/cached tokens, LLM calls, latency and cost.
- [ ] Publish task denominators, failures, exclusions, reproducibility manifests and benchmark limitations; do not infer broad capability from a small smoke subset.
- [ ] Complete final Discriminator Review and record benchmark results before marking P8 SHIPPED.

See docs/benchmarks/sec-ace.md for the detailed evaluation plan.

## Supporting local utilities (not phase releases)

- Operator protection: inert previews, private finalized-report export and local digest inspection.
- Runtime security: never-list patterns, POSIX sandbox limits for shell and codemode children, optional bubblewrap OS sandbox for shell (`--sandbox-backend`, honest fallback when absent; codemode children not wrapped), and a loopback traffic-recording proxy for HTTP and shell traffic (HTTPS CONNECT metadata only; browser not proxied). These are defense in depth, not a claim of safe isolation.
- Interface: standalone offline report reader, loopback live hunt dashboard (`lasr dashboard`) and CLI steering; not a full operational web UI or agent runtime.
- Beginner path and safety lab: loopback `lasr safety-lab` fixtures, offline scripted `lasr safety-demo`, and `lasr quickstart`; practice target, not a vulnerability benchmark.
- Session resume: `lasr sessions list|show` and `lasr hunt --resume RUN_ID` reconstruct single and team state from the event store; in-flight tool calls are not replayed.
- Local records and coordination: hash-chained `lasr benchmark --record` ledger with `lasr benchmark-records verify|list`, read-only `lasr diff-identity`, bounded state graph (`lasr state-graph`), and cooperative SQLite mutation leases for `write_file`.
- Authorized hunt utilities: operator policy gate (`--policy`), auth/WAF canary, program-aware polite pacing with Retry-After/backoff and block circuit breaker (`--max-rps`, `--max-retries`, `--pause-on-block`, `--program-guidelines`), operator identity jars and cross-identity diff (`--identities`), bounded HTTP burst (`http_burst`), out-of-band interaction correlator (`--oob-base`, `oob_issue`/`oob_poll`), pinned source index with hash-verified `fetch_source`, active reviewer controls with negative control and clean replay, Camoufox page-event network recorder, rabbit-hole cap, qualified blackboard observations with evidence-metadata binding, blind-spot frontier with planner snapshot priority and conclude gate (`--frontier-limit`, `--frontier-gate-conclude`), scoped/delta planner-worker snapshots, and the Layer-2 defensive pack (`lasr defensive-pack`, candidate rules from confirmed findings validated offline at zero false positives against operator-supplied legitimate traffic; metadata-only export by default, `--include-patterns` opt-in). These are supporting utilities, not phase releases.
- CodeGraph frontends: optional Tree-sitter lexical parsers for JavaScript/TypeScript, Go, Rust, Java, C/C++ and Ruby alongside Python; missing grammars are skipped and reported. Not a semantic CPG.
- Defensive evaluation: imported-result accounting with separate denominators for missing input, output and cached token measurements. No official Sec-ACE run is claimed.

See docs/reviews/local-report-reader-review.md. P5–P8 remain PLANNED.

## Cross-phase benchmark and delivery gates

For P5 onward, the offline release-evidence gate checks phase order, acceptance checklists, consistent status documents, and implementation-review records. See docs/reviews/quality-gate.md. A passing gate is not independent verification of the underlying claims.

- Every phase has explicit acceptance criteria, regression tests and a Discriminator Review.
- A phase is not SHIPPED because code was committed or a single CI run passed; the review must assess correctness, security boundaries and documented limitations.
- Measure actual provider token counts when available. Character-based estimates are not billing-grade.
- Compare alternatives on the same corpus, model, objective, prompt, task subset and resource budget.
- Keep raw evidence and operational history immutable; finalization redaction must not mutate canonical records.
- Treat external content and model output as untrusted data, never as authorization policy.
