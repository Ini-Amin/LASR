# LASR 0.5.1 Architecture

## 1. Canonical state model

The event store is the only canonical history. Events are append-only, hash-chained and optionally idempotent. Evidence bytes are stored separately by SHA-256 digest. Graphs and usage ledgers are deterministic projections.

## 2. Context compiler

For each reasoning objective, the compiler retains mandatory constraints, resolves dependency closure, checks source revisions, retrieves relevant optional context, applies diversity ranking, and fits candidates to a configured tokenizer budget. Mandatory context is never silently dropped. Compaction creates derived navigation digests and never replaces original evidence.

## 3. Typed graph projections

SurfaceGraph, EvidenceGraph, CoverageGraph and CodeGraph are isolated typed projections. Per-projection offsets permit incremental replay. Reducers are idempotent so a crash before checkpoint advancement can safely replay a batch. Graph snapshots capture a projection at its last applied event sequence and replay later events during restore.

## 4. Code intelligence

The optional Tree-sitter Python adapter extracts declarations and lexical call sites from explicitly authorized local Git working trees. It updates changed files only and uses repository-root-qualified node IDs. It is an AST and lexical call graph, not a complete Code Property Graph.

## 5. Authorization and capability boundaries

Authorization is loaded from an explicit, time-bounded JSON scope file. Repository paths must resolve beneath an approved root. The local-lab gateway accepts only literal loopback IPs, exact approved origins, explicit path prefixes, and GET/HEAD. DNS names, external IPs, state-changing methods, dot-segment paths, redirects, cookies, credentials and arbitrary headers are not supported. A kill switch, request budget, rate governor and audit events apply to every request.

The gateway is an application-level control; deployment should additionally isolate the process at the OS/container network layer.

## 6. Evidence verification

The independent verifier reads content-addressed evidence from the event store, recomputes its SHA-256, checks exact quotes, enforces a minimum proof level, and rejects mismatched source revisions. A model cannot directly mark a finding verified.

## 7. Finalization and redaction

Raw evidence, event history, operational telemetry and usage metadata remain unchanged during collection and analysis. Redaction occurs only when a report draft or completed task result is explicitly finalized. The final artifact carries source and output hashes plus a redaction count so the sanitized output remains traceable to the original input.

## 8. Runtime reliability

Idempotent events, immutable snapshots, atomic budget reservations, usage projections, structured logs and reproducibility manifests support reliable resumption and cost accounting.

## 9. Remaining boundaries

The prototype provides read-only source indexing and a local-only HTTP observation capability. It does not include exploit payload execution, state-changing requests, credential handling, arbitrary shell, persistence, evasion or external target automation.
