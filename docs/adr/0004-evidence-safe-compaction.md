# ADR 0004: Compaction creates derived digests

- Status: Accepted
- Date: 2026-12-15

## Context
Summarization can lose details, alter meaning, or make stale information look current.

## Decision
Compaction creates a derived digest with explicit source IDs and trust labels. It never modifies or deletes source records. Mandatory context and stale source items cannot be compacted. A digest is a navigation aid, not original proof.

## Consequences
- Context can shrink without destroying provenance.
- Digests must never be treated as original evidence.
- Retrieval quality and evidence retention need dedicated tests.
