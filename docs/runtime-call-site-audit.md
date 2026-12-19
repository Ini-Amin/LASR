# Runtime call-site audit

- Date: 2026-12-19
- Updated: 2026-12-20 for P6/P7 runtime wiring and the live OWASP evaluation.
- Repository: `/home/amen/Downloads/opencodejb/LASR`
- Base commit: `79787a7` (`feat: add offline packs with original LASR-authored content`, equal to `origin/main` at audit start)
- Method: AST import scan over `src/lasr/*.py`, symbol grep over `src/lasr`, `tests`, `docs`, and `README.md`, then manual inspection of each cited line.
- Scope: definition and call sites for context, compaction, knowledge, retrieval, verifier, gate, taxonomy, state graph, graph, blackboard, scheduler, leases, reliability, providers, report inspection, finding policy, and bundled packs.
- Evidence levels used in this document: `defined` (symbol exists), `referenced` (imported or called by another module), `reachable` (reachable from a runtime entry path), `executed` (exercised in a runtime path or test), `effective` (measured impact). Line citations below prove `defined` and `referenced` only; `executed` is called out separately where a runtime entry point is cited.

## Status vocabulary

| Status | Meaning |
|---|---|
| runtime default | Instantiated or called on the default `lasr hunt` path (team mode is the default, see `src/lasr/cli.py:1371`). |
| conditional | Active only when a flag, environment variable, config file, or runtime condition enables it. |
| optional | Implemented as an opt-in dependency or library API and not part of the default runtime path. |
| test-only / offline | Reached only from tests, demos, benchmarks, replay, or auxiliary CLI commands, not from `lasr hunt`. |

## Summary

| Component | Definition | Primary call sites | Status |
|---|---|---|---|
| ContextCompiler | `src/lasr/context.py:22` | `src/lasr/benchmark.py:35`, `src/lasr/demo.py:31`, `src/lasr/replay.py:42`, `src/lasr/cli.py:1292` | test-only / offline |
| ExtractiveCompactor | `src/lasr/compaction.py:8` | none in `src/`; `tests/test_compaction.py:3` | test-only |
| compact_messages | `src/lasr/engine.py:125` | `src/lasr/engine.py:715`, `src/lasr/team.py:1152`, `src/lasr/team.py:1525` | runtime default |
| SourceIndex / fetch_source | `src/lasr/knowledge.py:119`, `src/lasr/tools.py:2246` | `src/lasr/engine.py:565`, `src/lasr/engine.py:912`, `src/lasr/team.py:514`, `src/lasr/team.py:1424`, `src/lasr/tools.py:2312`, `src/lasr/tools.py:2333` | conditional |
| Bundled packs | `src/lasr/packs.py:312`, `src/lasr/packs.py:646` | `src/lasr/team.py:1135`, `src/lasr/team.py:1456`, `src/lasr/engine.py:933`, `src/lasr/tools.py:2367`, `src/lasr/tools.py:2392` | runtime default (prompt + tools) |
| BM25Index | `src/lasr/retrieval.py:61` | `src/lasr/knowledge.py:169`, `src/lasr/knowledge.py:236` | conditional (with SourceIndex) |
| HybridRetriever | `src/lasr/retrieval.py:117` | `src/lasr/benchmark.py:34` | test-only / offline |
| SentenceTransformerBackend | `src/lasr/retrieval.py:44` | none in `src/` | optional (unwired) |
| IndependentEvidenceVerifier | `src/lasr/verifier.py:25` | `src/lasr/tools.py:2162` | runtime default |
| ExecutionGate / ApprovalGate / ShellPolicy | `src/lasr/gate.py:472`, `src/lasr/gate.py:185`, `src/lasr/gate.py:321` | `src/lasr/tools.py:917`, `src/lasr/gate.py:512`, `src/lasr/engine.py:589`, `src/lasr/team.py:530` | runtime default (approval conditional) |
| taxonomy | `src/lasr/taxonomy.py:214`, `src/lasr/taxonomy.py:237` | `src/lasr/team.py:1426`, `src/lasr/tools.py:2127`, `src/lasr/delivery.py:90` | runtime default |
| state graph | `src/lasr/state_graph.py:19`, `src/lasr/state_graph.py:96` | `src/lasr/cli.py:640`, `src/lasr/cli.py:644` | test-only / CLI auxiliary |
| GraphProjection | `src/lasr/graph.py:12` | `src/lasr/codegraph.py:427`, `src/lasr/demo.py:14`, `src/lasr/snapshots.py:51` | test-only / offline |
| Blackboard | `src/lasr/blackboard.py:208` | `src/lasr/team.py:169`, `src/lasr/team.py:745`, `src/lasr/tools.py:901` | runtime default |
| BudgetedScheduler | `src/lasr/scheduler.py:6` | `src/lasr/demo.py:32`, `tests/test_scheduler.py:2` | test-only / demo |
| MutationLeaseManager | `src/lasr/leases.py:40` | `src/lasr/engine.py:596`, `src/lasr/team.py:537`, `src/lasr/tools.py:2078` | runtime default |
| reliability (UsageTracker, DiskBudget, CircuitBreaker, wrap_provider) | `src/lasr/reliability.py:180`, `:384`, `:602`, `:748` | `src/lasr/engine.py:539`, `src/lasr/engine.py:659`, `src/lasr/team.py:477`, `src/lasr/team.py:678` | runtime default (concurrency conditional) |
| providers | `src/lasr/providers.py:153`, `:88`, `:293` | `src/lasr/cli.py:693`, `src/lasr/cli.py:1443`, `src/lasr/cli.py:311` | conditional (CLI provider resolution) |
| report inspection | `src/lasr/report_inspection.py:40` | `README.md:1107`, `tests/test_report_inspection.py:7` | optional library API |
| finding policy | `src/lasr/finding_policy.py:18`, `:30` | `src/lasr/tools.py:2122`, `src/lasr/tools.py:2170`, `src/lasr/delivery.py:111`, `src/lasr/reviewer.py:91` | runtime default |

## Component details

### Context

- `ContextCompiler` is defined at `src/lasr/context.py:22`; `compile()` is at `src/lasr/context.py:41`; the default tokenizer is `CharacterHeuristicTokenizer` imported at `src/lasr/context.py:8` (`src/lasr/tokenizers.py:14`).
- Call sites:
  - `src/lasr/benchmark.py:6` (import), `src/lasr/benchmark.py:35` (instantiate) - offline benchmark.
  - `src/lasr/demo.py:5` (import), `src/lasr/demo.py:31` (instantiate) - offline demo.
  - `src/lasr/replay.py:8` (import), `src/lasr/replay.py:42` (`replay_context`) - replay.
  - `src/lasr/cli.py:14` (import), `src/lasr/cli.py:1292` (`lasr replay`) - CLI auxiliary command.
- No reference exists in `src/lasr/team.py` or `src/lasr/engine.py`. Status: test-only / offline. The README claim that context compiler is part of the shipped P1 runtime is therefore not true for the default hunt path.

### Compaction

- `ExtractiveCompactor` is defined at `src/lasr/compaction.py:8`; `compact()` is at `src/lasr/compaction.py:11`. It has no importer in `src/`; only `tests/test_compaction.py:3,11,22,30` uses it. Status: test-only.
- The runtime compaction is `compact_messages` at `src/lasr/engine.py:125`. It shrinks old tool results with `compact_framed` (`src/lasr/output.py:73`, imported at `src/lasr/engine.py:34`) and `truncate_for_context` (`src/lasr/engine.py:80`), then drops oldest turns.
- Call sites: `src/lasr/engine.py:715` (`_compact`, single mode), `src/lasr/team.py:1152`, `src/lasr/team.py:1525` (planner/worker loops). Status: runtime default, but it is truncation/drop, not the provenance-preserving extractive digest in `compaction.py`.

### Knowledge and retrieval

- `SourceEntry` is defined at `src/lasr/knowledge.py:38`; `SourceIndex` at `src/lasr/knowledge.py:119`; `SourceIndex.select()` at `src/lasr/knowledge.py:155`; `verify_sha256` at `src/lasr/knowledge.py:185`; `chunk_text` at `src/lasr/knowledge.py:189`; `select_chunks` at `src/lasr/knowledge.py:225`; `detect_install_suggestion` at `src/lasr/knowledge.py:254`.
- Loading is conditional:
  - Single mode: `src/lasr/engine.py:25` (import), `src/lasr/engine.py:256-259` (`LASR_SOURCE_INDEX` fallback), `src/lasr/engine.py:565-566` (`SourceIndex.load`).
  - Team mode: `src/lasr/team.py:43` (import), `src/lasr/team.py:514-515` (`SourceIndex.load`).
- Routing is written into the model prompt, not just an event:
  - `src/lasr/engine.py:912-930` selects one source, builds `source_line`, and appends `knowledge.route_selected`.
  - `src/lasr/team.py:1424-1443` does the same per worker intent and appends `knowledge.route_selected`.
  - The selected source name and a `fetch_source(...)` instruction are appended to the system prompt (`src/lasr/engine.py:933`) or worker message (`src/lasr/team.py:1456`).
- Actual content retrieval happens only if the model calls `fetch_source`:
  - Schema: `src/lasr/tools.py:308`; dispatch: `src/lasr/tools.py:1116`; handler: `src/lasr/tools.py:2246`.
  - Hash check: `src/lasr/tools.py:2312`; evidence blob write: `src/lasr/tools.py:2329`; chunk selection: `src/lasr/tools.py:2333`.
  - Gate validation: `src/lasr/gate.py:559`, `:606`, `:614`, `:632`, `:637`, `:745`, `:830`.
  - Codemode RPC: `src/lasr/codemode_child.py:235-243`, registered at `src/lasr/codemode_child.py:291`.
- Retrieval engines:
  - `BM25Index` (`src/lasr/retrieval.py:61`) is used by `knowledge.py:169` (index build) and `knowledge.py:236` (`select_chunks`).
  - `HybridRetriever` (`src/lasr/retrieval.py:117`, RRF fusion) is only called from `src/lasr/benchmark.py:34`.
  - `SentenceTransformerBackend` (`src/lasr/retrieval.py:44`) has no call site in `src/`.
- Bundled packs are always present in the default runtime prompt (`default_prompt_block` at `src/lasr/packs.py:646`; calls at `src/lasr/team.py:1135`, `src/lasr/team.py:1456`, `src/lasr/engine.py:933`) and exposed as `search_packs` / `read_pack` (`src/lasr/tools.py:2367`, `src/lasr/tools.py:2392`; `src/lasr/codemode_child.py:245-257`).
- Status: routing is conditional on a configured source index; fetched chunks are conditional on a model tool call; bundled pack search/read is runtime default. There is no measured counter for selected source -> fetched chunk -> finding citation in the current event set.

### Verifier

- `IndependentEvidenceVerifier` is defined at `src/lasr/verifier.py:25`; `VerificationError` at `src/lasr/verifier.py:12`.
- Called from `src/lasr/tools.py:54` (import) and `src/lasr/tools.py:2162` inside `record_finding`, after checking `evidence_sha256` and `evidence_quote` (`src/lasr/tools.py:2151-2166`).
- A failed verification sets `confirmed = False` and records the finding as held (`src/lasr/tools.py:2166-2180`).
- Status: runtime default.

### Gate

- Definitions: `HostRegistry` at `src/lasr/gate.py:68`, `ScopeView` at `src/lasr/gate.py:140`, `GateDecision` at `src/lasr/gate.py:156`, `ApprovalGate` at `src/lasr/gate.py:185`, `ShellPolicy` at `src/lasr/gate.py:321`, `ExecutionGate` at `src/lasr/gate.py:472`.
- `ExecutionGate` is instantiated at `src/lasr/tools.py:917` inside `ToolExecutor.__init__` (`src/lasr/tools.py:849`), so every tool call passes the gate in default runtime.
- `ApprovalGate` is constructed inside `ExecutionGate` at `src/lasr/gate.py:512`; the approval mode defaults to `auto` (`src/lasr/cli.py:95-98`) and the approver is passed from `ControlPlane` at `src/lasr/engine.py:589` and `src/lasr/team.py:530`.
- `ScopeView` is also used by the browser tool at `src/lasr/browser.py:375-376`.
- Status: runtime default; approval interaction is conditional on approval mode and the presence of an approver.

### Taxonomy

- `TaxonomyRule` at `src/lasr/taxonomy.py:62`; `classify_text` at `src/lasr/taxonomy.py:214`; `classify_finding` at `src/lasr/taxonomy.py:237`; `classify_test_class` at `src/lasr/taxonomy.py:261`.
- `classify_text` call sites: `src/lasr/team.py:1426`, `src/lasr/coverage.py:54`, `src/lasr/coverage.py:65`, `src/lasr/coverage.py:603`, `src/lasr/frontier.py:241`, `src/lasr/frontier.py:336`, `src/lasr/skills.py:22`.
- `classify_finding` call sites: `src/lasr/tools.py:2127-2128` (record_finding), `src/lasr/delivery.py:90-91` (delivery).
- `classify_test_class` has no call site in `src/`; it is a test/helper classifier.
- Status: runtime default for finding and intent classification; `classify_test_class` is test-only.

### State graph

- `StateGraph` at `src/lasr/state_graph.py:19`; `build_state_graph` at `src/lasr/state_graph.py:96`.
- Only call site: `src/lasr/cli.py:640` and `src/lasr/cli.py:644` (`lasr state-graph` command).
- Status: test-only / CLI auxiliary projection; not part of the hunt loop.

### Graph projections

- `GraphProjection` at `src/lasr/graph.py:12`; `SurfaceGraph` at `src/lasr/graph.py:257`; `EvidenceGraph` at `src/lasr/graph.py:265`; `CoverageGraph` at `src/lasr/graph.py:272`.
- `GraphProjection` is used by `src/lasr/codegraph.py:427`, `src/lasr/demo.py:14`, and `src/lasr/snapshots.py:51,80`.
- `SurfaceGraph`, `EvidenceGraph`, and `CoverageGraph` have no reference outside `src/lasr/graph.py` except tests.
- Status: test-only / offline.

### Blackboard

- `Blackboard` at `src/lasr/blackboard.py:208`; `Fact` at `:139`, `Hint` at `:173`, `Reason` at `:191`; `is_conclusive_observation` at `:85`.
- Call sites: `src/lasr/team.py:31` (import), `src/lasr/team.py:169`, `src/lasr/team.py:745`, `src/lasr/team.py:748`; `src/lasr/tools.py:32` (import), `src/lasr/tools.py:901`; `is_conclusive_observation` at `src/lasr/frontier.py:248`.
- Status: runtime default in team mode and tool writes.

### Scheduler

- `BudgetedScheduler` at `src/lasr/scheduler.py:6`.
- Only call sites: `src/lasr/demo.py:8,32-35`; `tests/test_scheduler.py:2,6,16`.
- Status: test-only / demo. The hunt runtime does not use it; budget enforcement happens through `BudgetLedger`/`UsageTracker` and the team loop.

### Leases

- `MutationLeaseManager` at `src/lasr/leases.py:40`; `LeaseConflict` at `src/lasr/leases.py:33`.
- Call sites: `src/lasr/engine.py:26` (import), `src/lasr/engine.py:596` (constructor argument); `src/lasr/team.py:45`, `src/lasr/team.py:537`; `src/lasr/tools.py:42` (import), `src/lasr/tools.py:2078`.
- Status: runtime default for tool execution.

### Reliability

- Definitions: `ModelPrice` at `src/lasr/reliability.py:59`; `PriceTable` at `:95`; `estimate_input_tokens` at `:167`; `UsageTracker` at `:180`; `UsageTrackingProvider` at `:322`; `DiskBudget` at `:384`; `ConcurrencyLimitedProvider` at `:549`; `CircuitBreaker` at `:602`; `wrap_provider` at `:748`.
- Call sites: `src/lasr/engine.py:539-552`, `src/lasr/engine.py:659-667`; `src/lasr/team.py:477-480`, `src/lasr/team.py:668-678`; `src/lasr/cli.py:772` (`DiskBudget` for `lasr cleanup`).
- `estimate_input_tokens` is used by `UsageTracker.begin` (`src/lasr/reliability.py:211`).
- `ConcurrencyLimitedProvider` is created by `wrap_provider` at `src/lasr/reliability.py:757` when `max_concurrency > 0`; `provider_max_concurrency` defaults to `4` (`src/lasr/engine.py:201`), so it is active by default.
- `usage_estimated` from `LLMResponse` is stored in settlement metadata at `src/lasr/reliability.py:237` and propagated to the engine summary (`src/lasr/engine.py:456,490,737,767,848`).
- Status: runtime default.

### Providers

- Definitions: `ProviderProfile` at `src/lasr/providers.py:88`; `ProviderStore` at `src/lasr/providers.py:153`; `fetch_models` at `:233`; `check_profile` at `:279`; `ResolvedProvider` at `:293`; `resolve_provider_for_role` at `:333`; `resolve_hunt_providers` at `:379` (line range around 379).
- Call sites: `src/lasr/cli.py:23-25` (import), `src/lasr/cli.py:693` and `src/lasr/cli.py:1443` (`resolve_provider_for_role` during hunt setup); provider subcommands at `src/lasr/cli.py:311,343,366,391,402,423,451,461`.
- Status: conditional (provider profile resolution used when configured by CLI/env; the engine and team loops receive resolved provider objects).

### Report inspection

- `ReportInspection` at `src/lasr/report_inspection.py:35`; `inspect_finalized_report` at `src/lasr/report_inspection.py:40`.
- No call site in `src/`. Referenced by `README.md:1107` as a library API and by `tests/test_report_inspection.py:7,18,24,28,44,49,51,56`.
- Status: optional library API / test-only.

### Finding policy

- `normalize_stubbed` at `src/lasr/finding_policy.py:18`; `validate_finding_controls` at `src/lasr/finding_policy.py:30`.
- Call sites: `src/lasr/tools.py:37` (import), `src/lasr/tools.py:2122` (`normalize_stubbed`), `src/lasr/tools.py:2170` (`validate_finding_controls`); `src/lasr/delivery.py:18,111`; `src/lasr/reviewer.py:16,91`.
- Status: runtime default.

## Modules with no importer in `src/lasr`

AST scan over `src/lasr/*.py` (relative and absolute imports, including imports inside functions) found these modules with no other `src/lasr` module importing them:

| Module | Non-test references | Classification |
|---|---|---|
| `artifact_safety.py` | docs only (`docs/reviews/operator-protection-increment.md:9`) | optional library API / test-only |
| `capabilities.py` | tests only | optional library API / test-only |
| `compaction.py` | none in `src/` | test-only |
| `defensive_results.py` | docs only (`docs/reviews/operator-protection-increment.md:12`) | optional library API / test-only |
| `lab.py` | none in `src/`; CLI uses `local_lab.py` and `safety_lab.py` (`src/lasr/cli.py:487,1274,1349`) | test-only / superseded |
| `release_gate.py` | run as `python -m lasr.release_gate` (CI and `verification/README.md:17`) | auxiliary module entry |
| `report_inspection.py` | README API example (`README.md:1107`) | optional library API / test-only |
| `snapshots.py` | tests only | optional library API / test-only |
| `ttda_benchmark.py` | run as `python -m lasr.ttda_benchmark` (`docs/benchmarks/ttda-synthetic.md:114`) | auxiliary module entry |
| `waf_reconcile.py` | docs only (`docs/research/repo-scan/_license-reuse-matrix.md:55`) | optional library API / test-only |

`cli.py` is excluded from the table because it is the CLI entry point.

## Token accounting

- `LLMResponse.usage_estimated` is set in `src/lasr/llm.py:117-127`: provider usage is used when present; otherwise input/output tokens are estimated with `_estimate_tokens` at `src/lasr/llm.py:77-78` (`(len(text) + 3) // 4`).
- `TiktokenTokenizer` (`src/lasr/tokenizers.py:42`) and `HuggingFaceTokenizer` (`src/lasr/tokenizers.py:62`) have no call site in `src/`; only `CharacterHeuristicTokenizer` (`src/lasr/tokenizers.py:14`) is imported by `src/lasr/context.py:8`.
- The settlement metadata records the `usage_estimated` boolean (`src/lasr/reliability.py:237`) and dashboard insights aggregate it (`src/lasr/dashboard_insights.py:75,85`), but the ledger does not record the delta between pre-call reservation estimate and settled usage, nor a per-run diagnostics status beyond the boolean.
- Status: char/4 fallback is runtime default; exact tokenizers are optional and unwired.

## Conclusions for the next tasks

1. Task B has three real wiring gaps: `ContextCompiler` is not in the hunt path, `ExtractiveCompactor` is not imported anywhere in `src/`, and the exact tokenizers are not used by default.
2. Task C should extend the existing `SourceIndex`/`BM25Index`/`HybridRetriever`/`packs.py` code instead of replacing it: the routing manifest, SHA-256 verification, evidence blob write, and RRF hybrid retriever already exist; the missing parts are the richer manifest fields, SQLite external pack storage, local CPU embeddings as a default-capable path, and utilization metrics.
3. Task E should tighten the existing `record_finding` gate (`src/lasr/tools.py:2147-2180`) and `reviewer`/`delivery` policy paths rather than creating a parallel validation layer.
4. Idle modules that can remain idle are documented above; any module claimed as shipped in README must either be wired or labeled optional.

## Post-Task B wiring update

The baseline findings above describe commit `79787a7`. After Task B:

- `ContextCompiler` is wired through `src/lasr/runtime_context.py` (`compile_state_buckets`) into `src/lasr/team.py` (`_state_snapshot`, planner and worker prompts) and `src/lasr/engine.py` (`_compiled_state`, `_inject_compiled_state`).
- `ExtractiveCompactor` is wired through `src/lasr/runtime_context.py` (`history_digest`) into `src/lasr/engine.py` (`compact_messages`), used by single mode and both team compaction sites.
- `UsageTracker` and `BudgetLedger` now record and expose `token_accounting`; see `docs/runtime-context.md` for details and the optional-component list.
- `src/lasr/runtime_context.py` is imported by both engines, so `compaction.py` is no longer test-only.

> Note: the summary table and line citations in the baseline audit above describe commit `79787a7`. The post-Task B, C and D/E sections below record later runtime wiring. Statuses in the baseline table remain historical, not current claims.

## Post-Task C knowledge update

- `SourceEntry` and `SourceIndex` carry richer manifest fields (`id`, `kind`, `bug_classes`, `use_when`, pinned `version`, `license`, `attribution`, `install_spec`) and validate the curated contract on load (`src/lasr/knowledge.py`).
- `src/lasr/data/source_index.json` is the bundled 45-entry curated index pinned to the LASR clean-room pack at `79787a7`, with SHA-256 hashes matching the checked-in pack files. `HuntConfig` selects it by default; `LASR_SOURCE_INDEX=off` or `--no-source-index` disables routing.
- `src/lasr/knowledge_pack.py` adds an external versioned SQLite pack with schema checks, content hash verification, atomic update, and rollback; `SourceIndex.load` detects `.db`/`.sqlite` paths automatically.
- `LocalHashingEmbeddingBackend` in `src/lasr/retrieval.py` is a deterministic CPU-only embedding channel. `knowledge.select` and `select_chunks` now run hybrid BM25 plus local semantic RRF while keeping the lexical gate; `SentenceTransformerBackend` stays optional.
- `record_finding` accepts optional `source_refs`, and `knowledge_utilization(store, run_id)` aggregates selected routes, fetched sources, chunk yield, hash mismatches, and finding citations. Both engines include the `knowledge` object in their runtime summary.
- Tests: `tests/test_knowledge.py`, `tests/test_knowledge_pack.py`, `tests/test_retrieval.py`.

## Post-Task D and E evaluation update

Task D (measure utilization, not existence):

- `src/lasr/knowledge_evaluation.py` defines `retrieval_metrics` (Hit Rate@K, Precision@K, MRR), `citation_metrics` (citation coverage, citation correctness, knowledge utilization rate, unsupported claim rate), and `knowledge_ablation` (offline retrieval context coverage on/off).
- `src/lasr/tools.py` exposes `knowledge_retrieve` with explicit result labels (`source_chunks_hash_verified`, `retrieval_failed_no_chunks_verified`, `no_manifest_entry_matched`, `no_source_index_configured`, `missing_query`) and appends `knowledge.retrieval_result`, `knowledge.route_selected` and `knowledge.source_fetched` events with intent, role and model attribution plus chunk hashes and sizes.
- `src/lasr/sec_ace_adapter.py` exposes `knowledge_retrieve` to adapter models through `sec_ace_worker_tool_schemas` and labels results honestly through `normalize_retrieval_result`. The external Sec-ACE harness is not vendored; no full sweep was resumed.
- `src/lasr/team.py` and `src/lasr/engine.py` include `knowledge_evaluation` in their runtime summaries.
- `lasr evaluate` (`src/lasr/cli.py`) reports event-based citation metrics, model calibration and abstention, and optional retrieval/ablation JSON case files. The ablation is an offline deterministic retrieval-context coverage fixture, not an LLM answer-quality benchmark; no claim that knowledge improves finding quality is made without measured runs.

Task E (model-independent contracts):

- `src/lasr/model_evaluation.py` adds deterministic `finding_schema_errors` and `intent_schema_errors` validators, per-model `calibration_report` and `abstention_summary`.
- Finding schema validation runs at the `record_finding` gate (`src/lasr/tools.py`); explicit `claimed_status=verified` without complete evidence is rejected at record time and logged as `hunt.claim_rejected`. Legacy callers without an explicit claim still reach the hash-bound verifier and are held, with the rejected claim logged.
- Intent schema validation runs at planner admission (`src/lasr/team.py`) and records `hunt.claim_rejected` plus `hunt.intent_rejected`.
- `abstain` is an official worker tool and `hunt.abstention` events are summarized per model, status and intent.
- Calibration compares claimed confidence and claimed verified status against recorded finding status and reviewer verdicts per model. Fixtures are deterministic; no live provider calibration claim is made yet.
- `src/lasr/cross_model.py` builds a per-dimension capability matrix with no composite score. `verification/cross_model_regression.py` runs the same bounded task slice against two synthetic offline models and is invoked by `verification/verify_p0_p7.bend`. Its label is `synthetic_offline_fixture_not_real_model_evidence`; it validates the harness and matrix, not real model comparison.

Remaining gaps after Tasks D/E:

- Graph-aware retrieval (`graph_context_items`, `state_graph.retrieve_state_graph_context`, and `CodeGraphIndexer`) is now wired into the default team/engine prompt path through `runtime_context.graph_context_block` and `state_graph_context_block`, with `context.graph` events. Runtime state-bucket compaction resolves transitive dependency closure, single-mode tool calls route through `CapabilityRegistry`, planning skips intents whose estimated cost meets or exceeds expected value, and report drafts are built from verified findings with redaction only at explicit finalization. P6 remains PLANNED for type-resolved semantic analysis, CFG and external taint adapters, and a real live-model benchmark.
- P6/P7 acceptance tests now cover graph retrieval, provenance-preserving compaction, duplicate actions, budgets, approvals, injection separation, evidence tampering, and dangling tool-call resume. A Discriminator Review and CI run URL are still required before any status change. README and `docs/roadmap.md` keep P6/P7 as PLANNED.
- A live single-model OWASP Juice Shop smoke run completed on 2026-12-19 with a bounded budget; see `docs/benchmarks/live-smoke.md`. A second bounded run with live evaluation metrics completed on 2026-12-20; see `docs/benchmarks/owasp-live-eval.md`. Live provider cross-model runs remain pending operator-run evidence.
