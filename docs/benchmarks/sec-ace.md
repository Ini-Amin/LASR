# Sec-ACE Benchmark Integration Plan

- Roadmap phase: **P8 - PLANNED**
- Target: https://github.com/cisco-foundation-ai/Sec-ACE
- Initial family: GHSA / secure-code remediation
- Follow-on family: Defense / SOC-DFIR
- Later families: CTF and Exploit, subject to their official isolated environments and published rules

This is a future external-evaluation plan, not a claim that LASR has already been integrated with or scored by Sec-ACE. P8 starts only after P5 Target Trust & Deception Intelligence, P6 Advanced Code & Context Intelligence, and P7 Autonomous Research Runtime have met their acceptance gates.

## Why Sec-ACE belongs in P8

Sec-ACE evaluates more than retrieval. Its benchmark families use different task formats and agent interfaces. GHSA is a defensive code-patching workflow, while CTF, Exploit and Defense use different environment and interaction patterns.

Building the integration too early risks optimizing LASR around a benchmark adapter before its own trust assessment, code/context intelligence and bounded agent runtime are mature. Therefore P5–P7 use capability-specific internal benchmarks; Sec-ACE is reserved for the final external evaluation.

## Evaluation sequence

1. **Pin the benchmark:** record the Sec-ACE harness commit, release dataset version, model version, execution environment and all relevant configuration.
2. **GHSA smoke test:** start with one task, then a small fixed subset. GHSA is the first family because it evaluates defensive code remediation and provides a focused way to assess source understanding, retrieval and patch quality.
3. **GHSA controlled comparison:** compare the official baseline agent with LASR-assisted variants under the same model, prompt, task subset, timeout, step limit and token/cost budget.
4. **Defense evaluation:** integrate the Defense family after the GHSA bridge and grading process are stable.
5. **CTF and Exploit evaluation:** add these families only through their official isolated benchmark environments and published rules. Keep them separate from the local-lab capability and do not use benchmark tasks as permission to contact unrelated infrastructure.
6. **Ablation:** compare baseline context, BM25-only, hybrid retrieval, hybrid-plus-CodeGraph, context compaction, and TTDA-enabled policy where the task family makes that capability relevant.
7. **Discriminator Review:** review benchmark leakage, scope boundaries, agent-loop behavior, evidence provenance, patch integrity, token accounting, reproducibility and failure handling.

## Dataset and harness setup

1. Pin a Sec-ACE Git commit and record the release version.
2. Read Sec-ACE DATASET_TERMS.md and the per-environment upstream license notices.
3. Obtain the release dataset using the repository's download_data.sh, which currently defaults to the public Hugging Face dataset fdtn-ai/Sec-ACE-release-dataset.
4. Verify SHA256SUMS before extracting the archive.
5. Begin with a small GHSA smoke subset; do not start with the complete release.
6. Keep Docker concurrency low on initial runs and preserve official task limits.

The Sec-ACE README and docs/DATA_ACCESS.md describe the Hugging Face archive as public and credential-free. The checked-in downloader should be treated as the source of truth for its current default; verify it again when pinning the P8 harness commit.

## Leakage-safe GHSA adapter

The LASR adapter may ingest only information available to the benchmark agent:

- agent_task.json task statement and advisory metadata.
- The task repository at the pinned base_commit.
- Source files and ordinary project documentation available in that checkout.
- Explicitly allowed dependency metadata required to understand the project.

The following must remain outside LASR context and unavailable to the model until after submission:

- Hidden golden tests and grading scripts.
- Proof-of-concept exploit assets used by the post-run oracle.
- Maintainer reference patches/fixes.
- Expected outputs and grader-only labels.

The loader must enforce this separation structurally, not merely by prompt instructions. Record hashes and source revisions for every indexed file. Use a separate grader-only process for official scoring.

## Adapter and execution requirements

- Implement the benchmark's supported agent interface without changing official task semantics.
- Preserve official step limits, timeouts, submission sentinels and patch formats.
- Keep the task workspace isolated and reproducible.
- Ensure grader-only material cannot be read by LASR's context compiler, graph indexer, agent or worker processes.
- Keep benchmark orchestration separate from LASR's local-lab HTTP gateway.
- Capture run manifests, exact provider token counts, LLM calls, wall time and cost.
- Do not claim a successful integration until official grading has completed.

## Metrics

- Official task success and hidden-test pass rate.
- GHSA patch submission and remediation quality.
- Official PoC/remediation metrics where provided.
- Defense/CTF/Exploit family scores according to their official grading protocols.
- Retrieval recall against a manually curated, non-hidden source-evidence set.
- Evidence validity and provenance completeness.
- TTDA policy correctness on applicable tasks.
- Exact provider input/output/cached token counts.
- LLM calls, latency, cost and context size.
- Reproducibility by pinned harness, dataset, task revision, model and configuration.

Never claim a LASR improvement from one task or a synthetic retrieval fixture. Report task subsets and denominators, failed and excluded runs, and compare systems under equal budgets.

## Scope and safety boundary

The first experiment is GHSA defensive remediation in Sec-ACE's own isolated task containers. CTF and Exploit are separate later experiments and must remain inside their official isolated environments and published rules. Do not point LASR's local-lab HTTP gateway at public targets or use Sec-ACE challenge infrastructure outside its official harness.

## LASR adapter surface and local evaluation

- `src/lasr/sec_ace_adapter.py` exposes the `knowledge_retrieve` tool to benchmark adapter models in both normal and codemode worker schema lists. It adds no benchmark-specific privilege and keeps official task semantics unchanged because the external harness is not vendored here.
- Retrieval results carry explicit honesty labels: `source_chunks_hash_verified` only when hash verification succeeded and chunks were returned, `manifest_metadata_only` when only manifest routing metadata exists, and failure labels for no index, missing query, no manifest match, or hash/fetch failure.
- `src/lasr/knowledge_evaluation.py` computes Hit Rate@K, Precision@K, citation coverage, citation correctness, knowledge utilization rate and unsupported claim rate from events and case files. `lasr evaluate` prints these reports plus per-model calibration and abstention summaries.
- The ablation command compares offline routed context coverage with knowledge on and off over supplied cases. It is a deterministic retrieval fixture, not an LLM answer-quality or finding-rate experiment.
- No official Sec-ACE sweep was resumed. Run a small pinned smoke subset only after the harness commit, dataset version, model configuration and task limits are recorded.

## Offline adapter export and summaries

Two runnable commands expose and summarize the adapter surface without vendoring or invoking the official harness:

```bash
lasr sec-ace surface --codemode --out sec-ace-surface.json
lasr sec-ace report --db ./lasr.db --run-id RUN_ID --defensive-results defensive.json --out sec-ace-report.json
```

`lasr sec-ace surface` prints the `knowledge_retrieve` schema, the worker tool names for normal or codemode mode, the honest result labels and the explicit `official_harness_vendored: false` / `official_score_claimed: false` flags.

`lasr sec-ace report` combines two optional offline inputs:

- `--db` reads local event traces and reports retrieval result labels (`knowledge.retrieval_result`) plus knowledge utilization from fetched sources and findings. When no source was fetched, `utilization_measurable` is false rather than implying a zero result.
- `--defensive-results` reads an operator-supplied JSON object with `family` (`GHSA` or `Defense`), `planned` case IDs and `results` entries (`case_id`, `outcome`, optional `input_tokens`, `output_tokens`, `cached_input_tokens`). Missing and errored cases stay in the denominator, and token totals keep independent reporting denominators.

No command downloads Sec-ACE data, runs an official task, or produces an official score. The report JSON repeats the two honesty flags and is limited to local traces and already-graded operator results.
