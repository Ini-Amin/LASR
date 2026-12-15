# LASR 0.3 Architecture

## 1. Canonical state model

The event store is the only canonical history. Each event contains an ID, type, timestamp, canonical JSON payload, previous hash, and event hash. Evidence bytes are stored separately by SHA-256 digest. Graphs are deterministic, rebuildable projections.

## 2. Context compiler

For each reasoning objective, the compiler retains mandatory constraints, resolves dependency closure, checks source revisions, retrieves relevant optional context, applies diversity ranking, and fits candidates to a configured tokenizer budget. Mandatory context is never silently dropped. Compaction creates derived navigation digests and never replaces original evidence.

## 3. Typed graph projections

- SurfaceGraph: repositories, hosts, services, routes, endpoints, parameters, identities and technologies.
- EvidenceGraph: observations, hypotheses, evidence, findings, validations and reports.
- CoverageGraph: objectives, surfaces, bug classes, actors, intents and coverage states.
- CodeGraph: repositories, files, classes, functions, methods and call sites.

All graph nodes and edges carry a graph kind and are derived from canonical events. Projection offsets allow incremental replay; reducers are idempotent so a crash before checkpoint advancement can safely replay a batch.

## 4. Code intelligence

The optional Tree-sitter Python adapter extracts declarations and lexical call sites from local Git working trees. It updates changed files only, removes graph nodes for deleted or changed source, and records content hashes and repository revisions. Call resolution is intentionally conservative: a call edge is emitted only when a local short-name match is unique.

This is an AST and lexical call graph, not a complete Code Property Graph. CFG, interprocedural data flow, taint propagation and other language frontends remain future extensions.

## 5. Git revision adapter

The Git adapter uses fixed, read-only Git commands with shell disabled. It hashes tracked and untracked non-ignored regular files, rejects symlinks and paths escaping the repository root, and compares hashes with the prior CodeGraph projection. It never fetches or changes branches.

## 6. Scheduler

The prototype uses deterministic best-first ranking:

priority = expected_utility * confidence / estimated_cost

It enforces a global estimated-cost budget and returns one intent. It does not execute work.

## 7. Staleness

Age alone does not invalidate evidence. Revision mismatches are tied to source hashes. The CodeGraph indexer removes obsolete symbol/call nodes for a changed file and rebuilds only that file. Original evidence remains immutable.

## 8. Security and trust boundaries

External content is untrusted data, never policy or operator instruction. Authorization and scope enforcement must live outside model prompts. Provider credentials must stay out of evidence, logs, and child process environments. The current prototype has no network capabilities.
