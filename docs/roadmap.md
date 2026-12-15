# Roadmap and delivery status

A phase is SHIPPED only after implementation, tests, acceptance criteria, and a Discriminator Review. Review records live in docs/reviews/.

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

## P5 — Sec-ACE benchmark integration · PLANNED

- [ ] Pin the Sec-ACE harness and release dataset versions.
- [ ] Build a leakage-safe GHSA task loader that excludes hidden tests, PoCs and reference fixes from model context.
- [ ] Add a LASR retrieval/context adapter for GHSA task source trees.
- [ ] Add a Sec-ACE-compatible agent bridge while preserving official task limits.
- [ ] Run a small GHSA smoke subset, then a controlled multi-task comparison.
- [ ] Add Defense evaluation after GHSA integration is stable.
- [ ] Compare baseline and LASR-assisted retrieval using official grading and cost/token metrics.
- [ ] Run a Discriminator Review and record benchmark results.

## Benchmark gates

Track exact input/output/cached tokens when provider tokenizers are available, LLM calls, context recall, mandatory-evidence retention, latency, cost, and task success. Never claim token savings from character estimates alone. Compare baseline and optimized context on the same corpus, model, objective, and budget.
