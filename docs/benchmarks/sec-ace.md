# Sec-ACE Benchmark Integration Plan

- Status: **PLANNED**
- Target: https://github.com/cisco-foundation-ai/Sec-ACE
- Initial family: GHSA / secure-code remediation
- Follow-on family: Defense / SOC-DFIR

This document is an evaluation plan, not a claim that LASR has already been integrated with or scored by Sec-ACE.

## Why start with GHSA

Sec-ACE GHSA is a defensive code-patching benchmark with 178 release tasks across seven language ecosystems. Each task provides a repository at a pre-fix commit and an advisory. The agent must submit a source patch; official grading applies the patch and runs hidden security tests. The GHSA pipeline is separate from the CTF/Exploit/Defense ReAct harness.

LASR already has read-only Git/Tree-sitter indexing, typed CodeGraph projections, context retrieval, tokenizer budgeting and evidence provenance. It does not yet have a Sec-ACE-compatible agent bridge or controlled patch-submission adapter. P5 adds those pieces.

## Dataset and harness setup

1. Pin a Sec-ACE Git commit and record the release version.
2. Read Sec-ACE DATASET_TERMS.md and the per-environment upstream license notices.
3. Obtain the release dataset using the repository's download_data.sh, which currently defaults to the public Hugging Face dataset fdtn-ai/Sec-ACE-release-dataset.
4. Verify SHA256SUMS before extracting the archive.
5. Start with one GHSA smoke task, then a small fixed subset. Do not begin with the complete 178-task release.
6. Keep Docker concurrency low on the initial run and preserve the official task limits.

The Sec-ACE README and docs/DATA_ACCESS.md describe the Hugging Face archive as public and credential-free. The current docs/EVALUATION.md contains an older paragraph describing a private S3 download path; the checked-in downloader is the source of truth for the current default.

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

## Proposed execution sequence

1. **Baseline:** run the official Sec-ACE GHSA agent on a small fixed task subset and retain predictions, trajectories, tokens, cost and wall time.
2. **LASR indexing:** create a read-only task workspace; index only the pinned source tree with CodeGraph.
3. **Context retrieval:** retrieve source/evidence using BM25, optional embeddings and graph-neighborhood ranking; compile under a real model tokenizer budget.
4. **Agent bridge:** implement the Sec-ACE BaseAgent contract or the GHSA backend's supported agent interface. Preserve official step limits, timeout and submission sentinel.
5. **Submission:** emit the patch in the exact format accepted by the GHSA runner. LASR's context and evidence layers must not inspect grader-only files.
6. **Official grading:** use Sec-ACE's grade_ghsa.sh and, where configured, its official PoC/remediation metrics. Do not replace official grading with LASR's own judgment.
7. **Ablation:** compare baseline context, BM25-only, hybrid retrieval, and hybrid-plus-CodeGraph under the same model, prompts, task subset and resource limits.
8. **Review:** run a Discriminator Review focused on data leakage, patch integrity, context recall, token accounting, evidence provenance and reproducibility.

## Metrics

- Official Exact / hidden-test pass rate.
- Official Remediation and PoC metrics where available.
- Patch submission and task completion rate.
- Retrieval recall against a manually curated, non-hidden source-evidence set.
- Mandatory instruction/scope retention.
- Exact provider input/output/cached token counts.
- LLM calls, latency, cost and context size.
- Reproducibility by pinned dataset, harness, source revision, model and configuration.

Never claim a LASR improvement from one task or from a synthetic retrieval fixture. Report the task subset and denominators, and compare runs under equal budgets.

## Scope boundary

The first experiment is GHSA defensive remediation in Sec-ACE's own isolated task containers. Do not point LASR's local-lab HTTP gateway at public targets or use Sec-ACE challenge infrastructure outside its official harness. CTF/Exploit testing is a separate later experiment and must stay inside the benchmark's isolated containers and published rules.
