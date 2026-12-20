# Sec-ACE Benchmark Integration Plan

- Roadmap phase: **P8 - SHIPPED (initial GHSA integration; later families partial)**
- Target: https://github.com/cisco-foundation-ai/Sec-ACE
- Initial family: GHSA / secure-code remediation
- Follow-on family: Defense / SOC-DFIR
- Later families: CTF and Exploit, subject to their official isolated environments and published rules
- Harness pin: Sec-ACE commit `42492585352c91c528fed11d6b99a0b3e963ed29`
- Dataset pin: Sec-ACE release v0.2.1 archive `source/release_full.tar.zst` with SHA-256 `2eae6805bf6dd4986e35eac6499bef6dbcf2e6a7d235e54d564ff30252426d96`, verified against `SHA256SUMS`; the extracted release contains 178 GHSA tasks in `ghsa_swebench.jsonl` and `tasks/`.
- Adapter config: `configs/lasr_ghsa.yaml` with SHA-256 `5d87883742f06b48233a4775e8fea01efbea13ac41d618aeaafe8a9bb6ef88f0`. It differs from official `ghsa_swebench.yaml` (SHA-256 `67ec7d7399b2db5e0ca44c54d4cbfe3803637bc4332f4d0e4bb5a0fd6e9658a5`) only in `agent.agent_class: "lasr_sec_ace_agent.LasrGhsaAgent"`.

P8 started after P5 Target Trust & Deception Intelligence, P6 Advanced Code & Context Intelligence, and P7 Autonomous Research Runtime met their acceptance gates. This document records the plan and the pinned GHSA smoke evidence. P8 is SHIPPED for the initial GHSA adapter and official smoke; Defense, CTF, Exploit, unmodified-baseline comparison and ablations remain partial as documented below. No full leaderboard score is claimed.

## Why Sec-ACE belongs in P8

Sec-ACE evaluates more than retrieval. Its benchmark families use different task formats and agent interfaces. GHSA is a defensive code-patching workflow, while CTF, Exploit and Defense use different environment and interaction patterns.

Building the integration too early risks optimizing LASR around a benchmark adapter before its own trust assessment, code/context intelligence and bounded agent runtime are mature. Therefore P5 to P7 use capability-specific internal benchmarks; Sec-ACE is reserved for the final external evaluation.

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

## P8 official GHSA smoke evidence (2026-12-21)

Pinned inputs:

- Harness: Sec-ACE commit `42492585352c91c528fed11d6b99a0b3e963ed29` checked out at `/tmp/opencode/Sec-ACE`.
- Dataset: release v0.2.1 archive verified with `sha256sum -c` against `SHA256SUMS`; 178 GHSA release tasks.
- Config: `configs/lasr_ghsa.yaml` differs from official `ghsa_swebench.yaml` only by `agent_class`. The official step limit (250), cost limit (0), timeouts, prompt templates and submit sentinel therefore remain unchanged.
- Adapter: `scripts/lasr_sec_ace_agent.py` defines `LasrGhsaAgent`, a subclass of the official `minisweagent.agents.ghsa_agent.GhsaAgent`. It copies the container `/repo` snapshot into a temporary directory, indexes it with LASR CodeGraph, and appends a bounded `<lasr_context>` block after the original task template without changing the advisory task text.
- Model: `openai/kr/claude-haiku-4.5` through a local OpenAI-compatible 9router gateway at `http://127.0.0.1:20128/v1`; `temperature=0.0`, `drop_params=true`, `parallel_tool_calls=true`, `tool_choice=auto`; `MSWEA_COST_TRACKING=ignore_errors`.
- Runtime: `/usr/bin/python3.11`, Docker 29.10.1, `WORKERS=1`, `MSWEA_SILENT_STARTUP=1`.

Representative run command (the requests smoke used the same command with `FILTER='^psf__requests-6655$'` and its own output directory):

```bash
cd /tmp/opencode/Sec-ACE
env OPENAI_API_KEY="$RKEY" \
  OPENAI_API_BASE=http://127.0.0.1:20128/v1 \
  OPENAI_BASE_URL=http://127.0.0.1:20128/v1 \
  PYTHONPATH=/tmp/opencode/Sec-ACE/agents/mini-swe-agent-ghsa/src:/tmp/opencode/Sec-ACE:/home/amen/Downloads/opencodejb/LASR/src:/home/amen/Downloads/opencodejb/LASR/scripts \
  MSWEA_SILENT_STARTUP=1 MSWEA_COST_TRACKING=ignore_errors \
  DATA_ROOT=/home/amen/Downloads/opencodejb/sec-ace-extract \
  PYTHON=/usr/bin/python3.11 MODEL=openai/kr/claude-haiku-4.5 WORKERS=1 \
  OUTPUT=/home/amen/Downloads/opencodejb/sec-ace-data/runs/ghsa-smoke-cipher-base-23 \
  CONFIG=/home/amen/Downloads/opencodejb/sec-ace-data/configs/lasr_ghsa.yaml \
  FILTER='^browserify__cipher-base-23$' \
  bash scripts/run_ghsa.sh
```

Official grading command:

```bash
cd /tmp/opencode/Sec-ACE
DATA_ROOT=/home/amen/Downloads/opencodejb/sec-ace-extract \
  PYTHON=/usr/bin/python3.11 JOBS=1 \
  GHSA_BUILD_ROOT=/home/amen/Downloads/opencodejb/sec-ace-data/ghsa-build \
  bash scripts/grade_ghsa.sh /home/amen/Downloads/opencodejb/sec-ace-data/runs/ghsa-smoke-cipher-base-23
```

### Observed results

| Task | Run directory under `sec-ace-data/runs` | Agent result | Patch chars | API calls | Official grade | Base result | Patched result | Interpretation |
|---|---|---|---:|---:|---|---|---|---|
| `psf__requests-6655` | `ghsa-smoke-requests-6655-haiku` | Submitted | 2981 | 98 | `gold_test_failed` (0/1) | exit 1 | exit 1 | Fixture-invalid: both base and patched runs fail during `tests/conftest.py:44` `nosan_server` setup with `ValueError: general_names must be a non-empty list` from `trustme`/`cryptography`, before the hidden assertion executes. No capability conclusion. |
| `browserify__cipher-base-23` | `ghsa-smoke-cipher-base-23` | Submitted | 971 | 70 | `gold_test_failed` (0/1) | exit 1 on hidden `Uint16Array` test | exit 1 with Node `SyntaxError` at `index.js:100` | Genuine model miss: base fails the hidden `Uint16Array` regression as expected; the model patch changed a `can’t switch encodings` string to an unescaped `'can't switch encodings'`, so the patched tree fails to parse. |

- Wall time: requests run logged 02:25:20 to 02:29:29 (about 249 seconds); cipher-base run logged 02:32:55 to 02:35:38 (about 163 seconds).
- Denominators: 2 tasks attempted, 2 patches submitted, 2 graded, 0 resolved; 1 valid capability observation (genuine model miss) and 1 fixture-invalid task. No full-release or leaderboard score is claimed. No Remediation judge or PoC oracle was run.
- Prompt integrity: both trajectories record `agent.agent_class = lasr_sec_ace_agent.LasrGhsaAgent`, preserve the `<security_advisory>` task once, and contain `<lasr_context>` exactly once in the user message.

Artifact hashes (SHA-256):

- `ghsa-smoke-requests-6655-haiku/preds.json`: `8f65f645718283241e0ea5b904665bf286865b32bf2cba3d77d51326adae8608`
- `ghsa-smoke-requests-6655-haiku/psf__requests-6655/psf__requests-6655.traj.json`: `26c0e615d89b4f3efbdee9f51bb407f3e609bbcfe33af7545b8125c8672fc457`
- `ghsa-smoke-requests-6655-haiku/grade/grade_summary.json`: `3720fc9b90796f42bbf9b8061dc3c04d0913d7a751c50397fefd66c68312c0f1`
- `ghsa-smoke-requests-6655-haiku/grade/tasks/verification_summary.json`: `9bc5e1acaed39380f1f91274682e8d2801e5396164fa76eaa747513c1876dc20`
- `ghsa-smoke-cipher-base-23/preds.json`: `87b7c5409e2090e934a7274aa89dc8d2b561c9ae8c2c31a0b32b0f830589eea9`
- `ghsa-smoke-cipher-base-23/browserify__cipher-base-23/browserify__cipher-base-23.traj.json`: `5da0e7abd8979b3c40d49ba5841d0a33fd2a53bae0191e8c785a15a291a26d21`
- `ghsa-smoke-cipher-base-23/grade/grade_summary.json`: `586709bd02a9129784aefbd11b83cc6752bd35a366d71c7d02c4102d96374541`
- `ghsa-smoke-cipher-base-23/grade/tasks/verification_summary.json`: `3a83bb2b133b25e5d7f7ef3be1cf501ace9783d8b13794bcfe73bde223c76eb5`

### Observed limitations

- Two-task smoke only, with one valid task. No unmodified-baseline comparison, no LASR ablation, no Defense/CTF/Exploit run, no full 178-task denominator, and no official Remediation or PoC metric.
- `psf__requests-6655` hidden test fixture is incompatible with the resolved `trustme`/`cryptography` pair in the pinned task image built from the official Dockerfile; it is excluded from capability conclusions.
- The local OpenAI-compatible gateway did not expose exact provider input/output/cached token counts. The trajectory records 98 and 70 API calls, `instance_cost: 0.0` under `ignore_errors`, and log-derived wall times.
- Only CodeGraph context injection was exercised in the GHSA agent loop; the `knowledge_retrieve` tool surface is covered by offline tests, not by this smoke.
- Model identity is recorded by model id and local gateway configuration; provider-side revision and billing are not pinned.

## LASR adapter surface and local evaluation

- `src/lasr/sec_ace_adapter.py` exposes the `knowledge_retrieve` tool to benchmark adapter models in both normal and codemode worker schema lists. It adds no benchmark-specific privilege and keeps official task semantics unchanged.
- Retrieval results carry explicit honesty labels: `source_chunks_hash_verified` only when hash verification succeeded and chunks were returned, `manifest_metadata_only` when only manifest routing metadata exists, and failure labels for no index, missing query, no manifest match, or hash/fetch failure.
- `src/lasr/knowledge_evaluation.py` computes Hit Rate@K, Precision@K, citation coverage, citation correctness, knowledge utilization rate and unsupported claim rate from events and case files. `lasr evaluate` prints these reports plus per-model calibration and abstention summaries.
- The ablation command compares offline routed context coverage with knowledge on and off over supplied cases. It is a deterministic retrieval fixture, not an LLM answer-quality or finding-rate experiment.
- No full Sec-ACE sweep was run. The pinned two-task GHSA smoke above is the only external harness execution recorded for P8.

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

These two commands do not download Sec-ACE data, run an official task, or produce an official score; their honesty flags refer to the offline CLI export surface. The separate external GHSA smoke and official grading results are recorded above.
