# ADR 0003: Graphs are projections, not canonical storage

- Status: Accepted
- Date: 2026-12-15

## Context
Separate code, asset, evidence, and coverage graphs are useful, but independently authoritative graphs create synchronization problems.

## Decision
Use typed graph projections derived from canonical events. Start with one lightweight adjacency representation. Add specialized projections only when a concrete query or benchmark justifies them.

## Consequences
- Graphs can be rebuilt from events.
- CodeGraph remains optional for black-box workflows.
- Incremental updates need deterministic reducers and revision-aware dependency tracking.
