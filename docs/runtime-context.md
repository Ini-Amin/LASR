# Runtime context wiring

- Date: 2026-12-19
- Scope: Task B of the runtime audit follow-up.
- Code: `src/lasr/runtime_context.py`, `src/lasr/engine.py`, `src/lasr/team.py`, `src/lasr/reliability.py`, `src/lasr/budget.py`, `src/lasr/cli.py`.

## ContextCompiler

- `runtime_context.compile_state_buckets` builds `ContextItem` objects from blackboard entries and findings, then compiles them with `ContextCompiler` using the char/4 heuristic token budget. Blackboard entry `depends_on`/`refs` and finding `depends_on`/`fact_ids` become explicit dependencies, so selection pulls in the transitive dependency closure and blocks an item with a missing or stale dependency.
- Team mode: `TeamEngine._state_snapshot` compiles `facts`, `hints`, `reasons`, `delta`, and `findings` against `0.75 * snapshot_char_cap`. Planner `delta` entries are mandatory so unseen entries are never silently dropped. The snapshot JSON keeps its previous keys and adds `context_plan` with selected/omitted counts, token budget, estimated tokens, warnings, tokenizer name, and exactness flag. Planner and worker snapshot calls pass `emit_event=True`, appending a `context.compiled` event with role and intent ID.
- Single mode: `HuntEngine._compiled_state` compiles blackboard notes and findings into a `[compiled state]` user message. `_inject_compiled_state` refreshes that message only when the selected state changes and appends `context.compiled` (role `single`).
- Default tokenizer remains `CharacterHeuristicTokenizer` (`char/4-approx`, `exact = false`). `--tokenizer` or `LASR_TOKENIZER` selects `char/4-approx`, `auto`, `tiktoken:<model>`, or `transformers:<model>`; explicit specs fail loudly when the optional dependency or tokenizer is missing, while `auto` records a labelled fallback reason. The resolved tokenizer is passed to `ContextCompiler`, `UsageTracker`, `BudgetLedger`, and run manifest metadata.

## Extractive compaction

- `engine.compact_messages(messages, budget, on_compaction=...)` now turns dropped messages into `ContextItem` records and runs `ExtractiveCompactor.compact()` to produce a `DERIVED DIGEST` with source IDs and trust labels. The digest is appended to the existing `[context compacted: ...]` notice, so the model keeps provenance instead of only a drop count.
- The helper measures critical fact retention: `critical_terms_before` (URLs, uppercase identifiers, numbers, paths, key=value pairs in dropped messages), `critical_terms_retained` (tokens present in the digest plus retained messages), and `retention_ratio`.
- `HuntEngine._compact` and both `TeamEngine` compaction sites pass `on_compaction` callbacks that append a `context.compacted` event with those measurements.

## Token accounting

- `UsageTracker.begin` stores the pre-call estimate (`estimate_input_tokens`, char/4 heuristic) keyed by reservation.
- `UsageTracker.settle` writes these fields into the usage ledger metadata: `tokenizer`, `usage_estimated`, `provider_usage_reported`, `estimated_input_tokens`, `estimated_output_tokens`, `estimate_delta_input`, `estimate_delta_output`.
- `UsageTracker.summary()` exposes `token_accounting` with `status` (`no_calls`, `provider_reported`, `estimated`, `mixed_estimated`), estimated/provider-reported call counts, deltas, and max absolute input delta.
- `BudgetLedger.summary()` aggregates the same status from ledger metadata for `lasr usage`; the text output prints a `token_accounting:` line and `--json` includes the object. Run runtime summaries and team status JSON also include `token_accounting`.
- `TiktokenTokenizer` and `HuggingFaceTokenizer` remain optional extras; they run only when explicitly selected (or when `auto` finds an installed one). `SentenceTransformerBackend` remains optional; `HybridRetriever` is used by the offline benchmark and by `knowledge.select`/`select_chunks` through `LocalHashingEmbeddingBackend`.

## Graph context and trust runtime

- `runtime_context.graph_context_block` and `state_graph_context_block` compile bounded CodeGraph and state-graph items through `ContextCompiler` using the resolved runtime tokenizer. Single and team planners/workers receive untrusted, provenance-labelled `[code graph context]` and `[state graph context]` blocks, and each call records a `context.graph` event with token, selection and tokenizer stats.
- `CodeGraphIndexer.derived_references` marks unchanged findings/evidence references stale after a re-index when a path changed, was removed, or is a dependent of a changed file.
- `trust_runtime.TrustRuntime` attaches the P5 `TTDAGuard` to the default `ToolExecutor` path. It observes authorized HTTP results passively, allows pre-assessment calls under scope, and enforces the guard once assessed; policy configuration errors fail closed. Disable with `--no-ttda` or `LASR_TTDA=0`.

## Optional or unwired components

These modules are not part of the default hunt path and are documented as optional, benchmark-only, or auxiliary entry points:

- `TiktokenTokenizer`, `HuggingFaceTokenizer` (`src/lasr/tokenizers.py`) and `SentenceTransformerBackend` (`src/lasr/retrieval.py`): optional extras; exact tokenizers require explicit selection and the embedding backend is not required by the default path.
- `HybridRetriever` (`src/lasr/retrieval.py`): used by the offline benchmark and by runtime knowledge routing/chunk selection through `knowledge.py` with the local CPU hashing embedder; `BM25` remains the lexical gate.
- `artifact_safety.py`, `capabilities.py`, `defensive_results.py`, `snapshots.py`, `report_inspection.py`, `waf_reconcile.py`: library APIs exercised by tests or documented for offline use.
- `release_gate.py` and `ttda_benchmark.py`: auxiliary module entry points (`python -m ...`).
- `lab.py`: superseded by `local_lab.py` and `safety_lab.py`; not imported by `src/`.
- `scheduler.py`: demo/test only; runtime budgets use `BudgetLedger`, `UsageTracker`, and the team loop.

## Tests

`tests/test_runtime_context.py` and `tests/test_tokenizers.py` cover default and explicit tokenizer selection, honest `auto` fallback, team snapshot compilation and events, mandatory delta retention, low-value omission under a tight cap, single-mode compiled-state injection, extractive digest retention, compaction event recording, and ledger/diagnostics estimate deltas. `tests/test_p6_p7_acceptance.py` adds CodeGraph/state-graph retrieval, provenance-preserving compaction, transitive dependency-closure compaction, single-mode capability-registry routing, cost-aware intent skipping, verified-only report drafts with finalization redaction, duplicate actions, budget limits, approval gates, injection separation, evidence tamper detection, and dangling tool-call resume coverage.
