# ADR 0001: Event store is canonical

- Status: Accepted
- Date: 2026-12-15

## Context
Multiple mutable stores for transcripts, graph nodes, findings, and summaries can drift out of sync.

## Decision
Use an append-only event log as canonical history. Graphs, indexes, and context summaries are projections. Store original evidence as immutable content-addressed blobs.

## Consequences
- State can be replayed and audited.
- Projections can be rebuilt.
- Hash chaining is not a signature; trusted checkpoints remain necessary for strong tamper evidence.
