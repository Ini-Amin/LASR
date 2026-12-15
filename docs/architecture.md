# LASR 0.1 Architecture

## 1. Canonical state model

The event store is the only canonical history. Each event contains an ID, type, timestamp, canonical JSON payload, previous hash, and event hash. Graph tables are rebuildable projections derived from graph events. Evidence bytes are stored separately by SHA-256 digest.

## 2. Context compiler

For each reasoning objective, the compiler:
1. Retains mandatory constraints first.
2. Resolves dependency closure.
3. Detects source-revision mismatches.
4. Excludes stale optional items and emits warnings.
5. Ranks optional candidates using relevance, freshness, confidence, cost, and lexical diversity.
6. Fits candidates to a token budget and reports omissions.

Mandatory context is never silently dropped. If it exceeds budget, the overrun is reported. Compaction creates derived navigation digests; it never replaces evidence.

## 3. Graph projections

Typed projections may include:
- SurfaceGraph: repositories, services, hosts, routes, endpoints, identities.
- EvidenceGraph: observations, hypotheses, evidence blobs, findings, verification events.
- CodeGraph: files, symbols, calls, data-flow edges, source revisions.
- CoverageGraph: objectives, surfaces, test categories, actors, coverage status.

All graph nodes and edges must be traceable to source events. CodeGraph is optional when source access exists.

## 4. Scheduler

The prototype uses deterministic best-first ranking:

`priority = expected_utility * confidence / estimated_cost`

It enforces a global estimated-cost budget and returns one intent. It does not execute work.

## 5. Staleness

Age alone does not invalidate evidence. The prototype supports explicit source-revision comparison. A future dependency invalidator should mark only facts and findings whose provenance intersects changed source nodes. Original evidence remains immutable.

## 6. Security and trust boundaries

- External content is untrusted data, never policy or operator instruction.
- Authorization and scope enforcement must live outside model prompts.
- Provider credentials must stay out of evidence, logs, and child process environments.
- Local control planes must not be exposed to the network by default.
- Future capability calls require audit records and fail closed on ambiguous authorization.

The current prototype has no network capabilities.
