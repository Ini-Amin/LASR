# LASR 0.4 Architecture

## 1. Canonical state model

The event store is the only canonical history. Events are append-only, hash-chained and optionally idempotent. Evidence bytes are stored separately by SHA-256 digest. Graphs and usage ledgers are deterministic projections.

## 2. Context compiler

For each reasoning objective, the compiler retains mandatory constraints, resolves dependency closure, checks source revisions, retrieves relevant optional context, applies diversity ranking, and fits candidates to a configured tokenizer budget. Mandatory context is never silently dropped. Compaction creates derived navigation digests and never replaces original evidence.

## 3. Typed graph projections

SurfaceGraph, EvidenceGraph, CoverageGraph and CodeGraph are isolated typed projections. Per-projection offsets permit incremental replay. Reducers are idempotent so a crash before checkpoint advancement can safely replay a batch. Graph snapshots capture a projection at its last applied event sequence and replay later events during restore.

## 4. Code intelligence

The optional Tree-sitter Python adapter extracts declarations and lexical call sites from local Git working trees. It updates changed files only and uses repository-root-qualified node IDs. It is an AST and lexical call graph, not a complete Code Property Graph.

## 5. Runtime reliability

- Event idempotency keys prevent duplicate ingestion and reject conflicting reuse.
- Snapshots are immutable, hash-verified and anchored to a verified event-log position.
- Usage events feed an event-backed ledger.
- Objective and provider budgets use atomic reservations before work is admitted.
- Structured JSONL logs redact fields with sensitive names.
- Run manifests record explicit safe configuration, version, revision and tokenizer metadata without copying environment secrets.

## 6. Security and trust boundaries

External content is untrusted data, never policy or operator instruction. Authorization and scope enforcement must live outside model prompts. Provider credentials must stay out of evidence, logs, and child process environments. The current prototype still has no network capability adapter.
