# ADR 0002: Context is compiled per objective

- Status: Accepted
- Date: 2026-12-15

## Context
Passing complete conversation history and raw tool output into every model call causes context growth and repeated analysis.

## Decision
Build a new context plan for each reasoning invocation. Retain mandatory constraints; retrieve, dependency-expand, freshness-check, diversity-rank, and budget optional context. Never modify source evidence during compaction.

## Consequences
- Context plans are inspectable and testable.
- Token estimates must eventually use provider tokenizers.
- Retrieval quality must be benchmarked to avoid omitting important evidence.
