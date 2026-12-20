# P6 Discriminator Review - Advanced Code & Context Intelligence

- Phase: P6
- Review type: adversarial in-session implementation review (not an independent external audit)
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Release implementation revision: `adee63b4723333af2229cfc02ae59c758fc86c72`
- Date: 2026-12-21

This review checks the P6 implementation against the roadmap acceptance criteria. It does not claim full type inference, a CFG, live-model token cost measurements, or an external benchmark score.

## Artifacts reviewed

- `src/lasr/codegraph.py` - multi-language lexical parsing, module/import relationships, conservative call resolution, incremental invalidation and graph context item generation.
- `src/lasr/taint.py` - isolated heuristic taint and Python data-flow adapter surface.
- `src/lasr/context.py`, `src/lasr/compaction.py`, `src/lasr/runtime_context.py`, `src/lasr/state_graph.py` - budgeted context selection, provenance-preserving compaction, dependency closure and runtime state-graph context blocks.
- `src/lasr/p6_benchmark.py` - deterministic synthetic offline context measurement harness.
- `tests/test_p6_codegraph_adapters.py`, `tests/test_p6_codegraph_runtime.py`, `tests/test_p6_benchmark.py`, `tests/test_codegraph.py`, `tests/test_codegraph_multilang.py`, `tests/test_p6_p7_acceptance.py`.
- `docs/benchmarks/p6-synthetic.md` - recorded local synthetic measurement.

## Adversarial checks

| Question | Result | Evidence |
|---|---|---|
| Do optional multi-language parsers silently overstate analysis precision? | No | Frontends are lexical and language-scoped; `test_extract_imports_covers_registered_languages` and `test_multi_parser_matches_python_parser` exercise the fallback and parser agreement paths. |
| Can ambiguous or unresolved calls be reported as resolved? | No | Conservative resolution records `resolution_status="ambiguous"` with candidates or `resolution_reason` for unresolved calls; cross-file resolution tests cover these markers. |
| Can an unchanged dependent finding or evidence reference keep stale graph context? | No | `CodeGraphIndexer.derived_references` marks dependent references stale after re-index; `test_indexer_marks_dependent_findings_and_evidence_references_stale`. |
| Can graph context exceed the prompt budget or lose provenance? | No | `seed_node_ids` and `graph_context_items` feed a bounded block with `refs` and budget truncation; runtime tests cover both single and team prompts. |
| Does a CodeGraph failure abort the hunt? | No | Runtime wiring degrades to no graph block; `test_codegraph_index_failure_degrades_without_aborting`. |
| Can stale optional items displace mandatory context? | No | Mandatory retention and stale optional exclusion are asserted by the synthetic benchmark and `ContextCompiler` tests. |
| Can compaction drop transitive dependencies or turn a digest into proof? | No | `test_state_bucket_compaction_includes_transitive_dependency_closure` covers closure and missing-dependency fail-closed behavior; compaction keeps provenance refs and labels summaries `derived_digest` / not proof. |
| Does the benchmark claim exact tokens or live-model results it did not measure? | No | Reports `char/4-approx` with `tokenizer_exact=false` and labels the run `synthetic-offline`; exact comparison uses a synthetic test double. |

## Findings

### P6-I1 - Graph context needed explicit bounding and provenance

**Severity:** High
**Status:** Resolved

Graph-derived context could grow with neighborhood size and lacked a uniform provenance marker when injected into prompts. The implementation now ranks seeds from the repository root, expands bounded neighborhoods, caps the injected block by character budget, and labels entries with node/path `refs`. Runtime tests verify bounded CodeGraph blocks and state-graph blocks carry `not instructions` markers.

### P6-I2 - Compaction needed transitive dependency closure and fail-closed behavior

**Severity:** High
**Status:** Resolved

Selecting a fact with transitive references could omit its evidence chain, while a missing dependency could be silently truncated. `compile_state_buckets` now resolves transitive dependencies and rejects selection with a `missing dependency` warning when a required reference is absent. Regression tests cover both paths, and mandatory buckets are retained with warnings.

### P6-I3 - Incremental invalidation needed to reach derived references

**Severity:** Medium
**Status:** Resolved

Re-indexing changed files updated symbols, but unchanged derived findings and evidence references could remain apparently current. `CodeGraphIndexer` now tracks and marks dependent references stale; `test_indexer_marks_dependent_findings_and_evidence_references_stale` verifies the behavior.

### P6-I4 - Multi-language frontends remain lexical

**Severity:** Medium
**Status:** Accepted

Tree-sitter or lexical frontends for JavaScript/TypeScript, Go, Rust, Java, C/C++ and Ruby cover declarations, imports and call sites when optional grammars are installed, but type inference, CFG construction and deeper data-flow analysis remain open. Roadmap item is marked `[~]` with this limitation.

### P6-I5 - Taint and data-flow adapters are heuristic

**Severity:** Medium
**Status:** Accepted

Python data-flow and heuristic taint adapters ship behind an isolated adapter protocol, but no CFG builder or external CodeQL/Joern adapter is included. Their outputs are treated as heuristic context, not proof; roadmap item is marked `[~]`.

### P6-I6 - Synthetic benchmark is regression evidence only

**Severity:** Medium
**Status:** Accepted

The benchmark uses 23 synthetic items, a fixed deterministic fixture, no embedding model and no live provider. It reports recall 1.0, stale optional selected 0, mandatory retained true, selected tokens 539 (`char/4-approx`), and no live cost measurement. It is explicitly labelled `synthetic-offline` and is not a Sec-ACE score.

### P6-I7 - Resolution intentionally conservative

**Severity:** Low
**Status:** Accepted

Imported constructors, Python package `__init__` re-exports and relative TypeScript imports resolve only when unambiguous; otherwise calls remain ambiguous or unresolved with recorded candidates/reasons. This avoids false certainty at the cost of missed edges.

## Verification evidence

- `pytest -q tests/test_p6_benchmark.py tests/test_p6_codegraph_adapters.py tests/test_p6_codegraph_runtime.py`: **13 passed**.
- `pytest -q tests/test_p7_runtime.py tests/test_p6_p7_acceptance.py`: **33 passed** (acceptance file exercises shared runtime, compaction and state-graph checks).
- `python3 -m lasr.release_gate`: PASS before adding the P6 release record; final release metadata is recorded in `docs/reviews/p6-release.json` after successful CI.
- Full repository pytest, ruff, mypy and CI evidence are tracked in `docs/reviews/p6-release.json`.

## Limitations carried into the release record

- In-session review only; no independent external audit.
- Multi-language parsing, CFG, external taint adapters and deeper cross-file type resolution remain partial roadmap items.
- Benchmark is synthetic/offline; no live model cost, semantic embedding or external benchmark score is claimed.
- Exact tokenizer comparison is a deterministic synthetic test double, not a provider tokenizer.
