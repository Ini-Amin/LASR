# P8 Discriminator Review - Sec-ACE Integration & Evaluation

- Phase: P8
- Review type: adversarial in-session implementation review (not an independent external audit)
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Release implementation revision: `adee63b4723333af2229cfc02ae59c758fc86c72`
- Date: 2026-12-21

This review checks the P8 implementation and the pinned GHSA smoke evidence. It does not claim a full Sec-ACE leaderboard score, an official Remediation or PoC result, or completed Defense, CTF or Exploit family evaluation.

## Artifacts reviewed

- `scripts/lasr_sec_ace_agent.py` - `LasrGhsaAgent`, the external Sec-ACE GHSA adapter that copies the container `/repo` snapshot, indexes CodeGraph context and appends bounded `<lasr_context>` to the official instance template.
- `src/lasr/sec_ace_adapter.py`, `src/lasr/knowledge_evaluation.py`, `src/lasr/defensive_results.py` and `src/lasr/cli.py` - offline retrieval surface, trace/report summaries and defensive-result accounting.
- `tests/test_p8_sec_ace.py`, `tests/test_p8_lasr_ghsa_agent.py`, `tests/test_sec_ace_cross_model.py` - offline adapter, CLI, retrieval-label, cross-model and GHSA adapter tests.
- `docs/benchmarks/sec-ace.md` - pinned harness, dataset, config, model, commands, denominator accounting, hashes and limitations.
- External smoke artifacts under `/home/amen/Downloads/opencodejb/sec-ace-data/runs/ghsa-smoke-requests-6655-haiku`, `ghsa-smoke-cipher-base-23` and config `configs/lasr_ghsa.yaml`.

## Adversarial checks

| Question | Result | Evidence |
|---|---|---|
| Does the LASR config change official task semantics, timeouts, step limits or grading? | No | `configs/lasr_ghsa.yaml` (SHA-256 `5d878837...`) differs from official `ghsa_swebench.yaml` (SHA-256 `67ec7d73...`) only by `agent.agent_class: "lasr_sec_ace_agent.LasrGhsaAgent"`; official loop, step limit 250, cost limit 0, timeout and submit sentinel remain intact. |
| Can adapter context replace or duplicate the official advisory prompt? | No | `test_lasr_agent_appends_bounded_context_without_changing_task` and `test_lasr_agent_does_not_inject_context_twice` cover prompt preservation and single injection; both recorded trajectories contain `<security_advisory>` once and `<lasr_context>` once. |
| Can grader-only hidden tests, gold patches or PoCs leak into LASR context? | No in this path | The adapter copies only the agent container `/repo` snapshot and indexes project source with CodeGraph; `test_build_code_context_indexes_leakage_clean_repo_copy` exercises that copy. The official grader applies hidden `test_patch.diff` and the model patch in separate grader images after submission. |
| Can context injection be unbounded or abort a task on indexing failure? | No | `test_adapter_context_budget_is_respected` bounds rendered detail lines; `test_build_code_context_fails_open_when_repo_copy_fails` and `test_lasr_agent_without_container_fails_open` verify fail-open handling. |
| Did the official harness and grader actually run? | Yes | Both smoke runs produced `preds.json`, trajectories and `grade/grade_summary.json`; the `browserify__cipher-base-23` run is a genuine model miss (`gold_test_failed`) with base failing the hidden `Uint16Array` test and the patched tree failing to parse due to a model-introduced syntax error. |
| Is the reported status honest about small denominators and the broken fixture? | Yes | `docs/benchmarks/sec-ace.md` reports 2 tasks attempted, 2 graded, 0 resolved, one valid genuine miss and one fixture-invalid `psf__requests-6655` task, and states that no full or leaderboard score is claimed. |
| Are exact token counts or dollar cost overclaimed? | No | The benchmark document reports API calls (98 and 70), wall times from logs and `instance_cost: 0.0` under `ignore_errors`, and explicitly states that exact provider token counts and cost were unavailable from the local gateway. |
| Does the offline CLI surface still report honest flags? | Yes | `test_adapter_surface_manifest_exposes_retrieval_and_honesty_flags`, `test_cli_sec_ace_surface_exports_schema` and `test_cli_sec_ace_report_combines_trace_and_defensive_metrics` cover the explicit honesty flags and combined local summaries. |
| Is the external model revision fully pinned? | Partially | Model id `openai/kr/claude-haiku-4.5`, local OpenAI-compatible gateway URL, sampling parameters and cost policy are recorded; provider-side revision and billing are not available. |

## Findings

### P8-I1 - Official harness integration needed real execution and grading evidence

**Severity:** High
**Status:** Resolved

The P8 implementation previously had only offline adapter and summary tests. A pinned Sec-ACE commit was checked out, the release v0.2.1 archive was verified, two GHSA task containers were run through the official `scripts/run_ghsa.sh` path with `LasrGhsaAgent`, and both patches were graded with `scripts/grade_ghsa.sh`. Both official grade summaries and trajectories are recorded with hashes in `docs/benchmarks/sec-ace.md`. The `browserify__cipher-base-23` result is a valid model miss, so the smoke proves end-to-end execution and grading rather than only adapter construction.

### P8-I2 - Prompt semantics and leakage boundary needed trajectory-level confirmation

**Severity:** High
**Status:** Resolved

The LASR config diff is limited to `agent.agent_class`, prompt-preservation and single-injection tests pass, and both recorded trajectories show the advisory task once plus one bounded `<lasr_context>` block. The adapter copies only `/repo`, while hidden tests and patches are applied by the separate grader after submission. The benchmark document records both the prompt checks and the structural separation limitation that PoC and full-family evaluation remain post-run work.

### P8-I3 - Adapter context must be bounded and fail open

**Severity:** Medium
**Status:** Resolved

`LasrGhsaAgent` appends context without replacing the official template, respects `_MAX_CONTEXT_CHARS` in rendered detail lines, and returns an unavailable/no-container context instead of aborting the task when indexing inputs are missing. Regression tests cover budget, copy failure, missing container and duplicate-template cases.

### P8-I4 - One smoke task was fixture-invalid under resolved test dependencies

**Severity:** Medium
**Status:** Accepted

`psf__requests-6655` failed in `nosan_server` fixture setup in both base and patched grader runs with `ValueError: general_names must be a non-empty list` from `trustme`/`cryptography` before the hidden assertion ran. It is excluded from capability conclusions and kept in the attempted denominator as fixture-invalid.

### P8-I5 - Partial family, baseline and ablation coverage

**Severity:** Medium
**Status:** Accepted

Only GHSA was executed, with two attempted tasks and one valid capability observation. Defense, CTF and Exploit family runs, unmodified-baseline comparison, retrieval/CodeGraph/compaction/TTDA ablations, Remediation judge and PoC oracle remain partial roadmap items. No broad capability inference is made.

### P8-I6 - Exact token accounting and cost are incomplete

**Severity:** Medium
**Status:** Accepted

The local OpenAI-compatible gateway returned no provider token usage or billing data. The trajectory records API calls only and `instance_cost: 0.0` with cost tracking set to ignore errors. Exact input/output/cached token counts, latency distribution and dollar cost remain unmeasured.

### P8-I7 - `knowledge_retrieve` was not exercised in the GHSA smoke loop

**Severity:** Low
**Status:** Accepted

The offline `lasr sec-ace surface` and report tests cover `knowledge_retrieve` labeling and trace summarization, while the GHSA smoke adapter exercised CodeGraph context injection only. This is documented and does not overstate tool-level benchmark coverage.

### P8-I8 - Local gateway model revision is not provider-pinned

**Severity:** Low
**Status:** Accepted

The recorded model id, gateway endpoint and model kwargs pin local configuration, but not a provider-side immutable model revision. Reproducibility is limited to the local 9router deployment available on 2026-12-21.

## Verification evidence

- `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy python3 -m pytest -o addopts='' -q tests/test_p8_sec_ace.py tests/test_p8_lasr_ghsa_agent.py tests/test_sec_ace_cross_model.py`: **24 passed**.
- `ruff check src tests scripts`: **All checks passed**.
- `mypy src/lasr --ignore-missing-imports`: **Success: no issues found in 86 source files**.
- Full repository pytest with proxies unset: 834 passed, 1 skipped in 162.20s; `coverage report --fail-under=82`: 90%.
- `node --test tests/*.test.mjs`: 20 passed.
- `cargo test --locked` in `tools/lasr-review`: passed (unit and integration tests).
- `python3 -m lasr.release_gate`: PASS after recording the release evidence; final result tracked in CI.
- CI run `https://github.com/Ini-Amin/LASR/actions/runs/50655292026` for implementation revision `adee63b4723333af2229cfc02ae59c758fc86c72`: **success**, including ruff, mypy, Node tests, Rust tests, coverage gate and release gate.
- Official smoke and grading commands, outputs and artifact hashes: `docs/benchmarks/sec-ace.md`.

## Limitations carried into the release record

- In-session implementation review only; no independent external audit.
- Two-task GHSA smoke with one valid model miss and one fixture-invalid task; no full 178-task score, Remediation/PoC judge or leaderboard claim.
- Defense, CTF, Exploit, unmodified-baseline comparison and ablations remain partial roadmap items.
- Exact provider token counts, cached tokens and dollar cost were not available from the local gateway; only API calls and wall time are reported.
- Only CodeGraph context injection was exercised in the GHSA agent loop; `knowledge_retrieve` remains covered by offline tests.
- Local gateway model revision and billing are not provider-pinned.
