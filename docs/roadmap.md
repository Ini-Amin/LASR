# Roadmap

## P0 — Runtime proof (prototype)

- [x] Append-only event store and hash-chain verification.
- [x] Content-addressed evidence storage.
- [x] SQLite graph projection and neighborhood traversal.
- [x] Explicit source-revision staleness marker.
- [x] Mandatory context retention and dependency closure.
- [x] Stale optional context exclusion.
- [x] Deterministic context selection and budget report.
- [x] Budgeted scheduler that does not execute tasks.
- [x] Offline demo and unit tests.

## P1 — Context quality

- [ ] Provider tokenizer adapters for exact token counts.
- [ ] BM25 retrieval and reciprocal-rank fusion.
- [ ] Optional embedding-based similarity.
- [ ] Graph-aware retrieval and bounded neighborhood expansion.
- [ ] Extractive compaction with explicit source references.
- [ ] Context replay tests and retrieval benchmarks.

## P2 — Graph intelligence

- [ ] Deterministic event-to-projection reducers.
- [ ] Separate SurfaceGraph, EvidenceGraph, and CoverageGraph schemas.
- [ ] Git revision adapter and dependency-aware invalidation.
- [ ] Tree-sitter parser adapter for local repositories.
- [ ] Incremental symbol and dependency graph updates.
- [ ] Optional CodeQL / Joern integrations where supported.

## P3 — Runtime reliability

- [ ] Snapshot and event replay.
- [ ] Idempotent event ingestion.
- [ ] Concurrency and crash-recovery tests.
- [ ] Per-objective and per-provider budget ledger.
- [ ] Structured observability and reproducible run manifests.

## P4 — Authorized capability adapters

Only after runtime and policy tests pass:
- [ ] Explicit authorization context and capability interface.
- [ ] Scope enforcement outside the LLM.
- [ ] Network egress choke point, kill switch, rate limits, and audit logs.
- [ ] Read-only source analysis adapter.
- [ ] Isolated local-lab adapter.
- [ ] Independent evidence verifier.

## Benchmark gates

Track input/output/cached tokens, LLM calls, context recall, evidence retention, latency, cost, and task success. Do not claim token savings from character estimates alone.
