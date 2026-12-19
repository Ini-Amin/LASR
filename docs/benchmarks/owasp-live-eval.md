# OWASP Juice Shop live smoke and evaluation

- Date: 2026-12-20
- Base commit: `0671c67` with uncommitted P6/P7 runtime changes in the working tree
- Target: OWASP Juice Shop container `bkimminich/juice-shop:latest` (image digest `sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d`), published on `http://127.0.0.1:3000`
- Provider: OpenRouter profile with `nvidia/nemotron-3.5-lightning:free`; the API key was supplied through environment variables and is not stored in the repository
- Scope: one bounded team-mode reconnaissance smoke run with one worker. This is an integration smoke test, not a Sec-ACE benchmark, not a vulnerability discovery score, and not a cross-model quality comparison.

## Command shape

```bash
export LASR_LLM_BASE_URL=https://openrouter.ai/api/v1
export LASR_LLM_API_KEY=...
export LASR_LLM_MODEL=nvidia/nemotron-3.5-lightning:free
lasr hunt \
  --target http://127.0.0.1:3000 \
  --goal "Inspect the OWASP Juice Shop target with bounded GET requests only: fetch / and /rest/admin/application-version, then use add_note kind=fact with the verbatim version response as quote and the exact evidence_sha256 from the version request tool result. Do not search the trace, do not attempt exploitation, and do not claim verified findings." \
  --db /tmp/opencode/lasr-owasp-1/lasr.db \
  --workspace /tmp/opencode/lasr-owasp-1/ws \
  --mode team --workers 1 --max-rounds 2 \
  --max-tool-calls 16 --max-tool-calls-per-intent 6 \
  --max-llm-calls 16 --llm-timeout 90 \
  --no-reviewer --codemode off --approval-mode auto --timeout 300
```

## Observed result (run `5c998694a2d6`)

- Run status: `budget_llm_calls` after 16 LLM calls and 14 tool calls.
- Blackboard: 3 facts and 4 reasons. Coverage: 2 intents, 10 of 20 asset-class cells covered (`coverage_ratio` 0.5).
- The real HTTP tool results recorded `GET /rest/admin/application-version` as status 200 with body `{"version":"20.5.0"}` and evidence hash `7e6fb104bfba741e28268687dd8ac8c237d8f955699e3e353b3b51034d25cb8a`.
- The run also fetched `/` and recorded a spill file for the 11165-byte HTML response with SHA-256 `ce98712b3329cb11a018830c5d16f29c9bf8db1124b24f4e8766aaf2aec49e63`.
- One informational finding was recorded: `OWASP Juice Shop application version endpoint version detection`, severity `info`, status `confirmed`, with the version body as the verbatim evidence quote. The goal asked the model not to claim verified findings, so this is a model-behavior deviation to track; the verifier still bound the claim to a real evidence blob and a replay request.
- Token accounting: `provider_reported` with 16 provider-reported calls, 0 estimated calls, 161983 input tokens, 9778 output tokens, and 109824 cached input tokens. The default tokenizer remains `char/4-approx` for pre-call estimates.

## Evaluation

The event database was evaluated with `lasr evaluate`:

```bash
lasr evaluate \
  --db /tmp/opencode/lasr-owasp-1/lasr.db \
  --run-id 5c998694a2d6 \
  --retrieval-cases /tmp/opencode/eval-retrieval-cases.json \
  --ablation-cases /tmp/opencode/eval-ablation-cases.json \
  --k 3 \
  --out /tmp/opencode/lasr-owasp-1/evaluate-full.json
```

### Live-run knowledge and calibration metrics

| Metric | Value |
|---|---|
| Routes selected | 2 |
| Sources fetched | 0 |
| Findings total | 1 |
| Findings with source refs | 1 |
| Citation coverage | 1.0 |
| Citation correctness | 0.0 |
| Knowledge utilization rate | 0.0 |
| Unsupported claim rate | 0.0 |
| Model claims | 1 |
| Confirmed findings | 1 |
| Verified precision | 1.0 |
| Mean claimed confidence | 1.0 |
| Confidence gap | 0.0 |
| Abstentions | 0 |

Citation correctness is 0.0 because the finding cited `surface_mapping`, which was routed but never fetched with hash-verified chunks. This is the honest expected result for a run that did not call `fetch_source` or `knowledge_retrieve`.

### Offline retrieval cases

Four deterministic retrieval cases were supplied for xss, lfi, sqli, and ssrf routing:

| Metric | Value |
|---|---|
| Cases | 4 |
| Hit Rate@3 | 1.0 |
| MRR | 0.875 |
| Precision@3 | 0.375 |

The ssrf case ranked `ssrf_audit` first and `ssrf_flow` second, which reduced MRR to 0.875 while still producing a hit at k=3.

### Offline ablation

Three cases compared routed knowledge context against a generic baseline context:

| Metric | Knowledge on | Knowledge off |
|---|---|---|
| Expected source coverage | 1.0 | 0.0 |
| Context chars per case | 228.0 | 52.0 |
| Token estimate per case | 57.3 | 13.0 |

The quality delta is 1.0 in this fixture. This is a deterministic retrieval ablation, not an LLM answer-quality benchmark. Token counts use the character heuristic.

### Offline context benchmark

`lasr benchmark --token-budget 350` reported:

- 3 cases, mean expected context recall 1.0.
- Lexical recall at 5 and hybrid recall at 5 both 1.0.
- Stale optional context excluded and mandatory context retained.
- Mean estimated tokens 291 and tokenizer status `approximate` (`char/4-approx`).

## Limitations

- One local OWASP target and one free shared-pool model. The run stopped on the LLM call budget before broad coverage.
- The run performed bounded GET reconnaissance only. It did not test exploitation, authentication bypass, injection, or business logic.
- The single confirmed finding is informational version disclosure, not a vulnerability claim.
- No live provider cross-model capability matrix was run; `verification/cross_model_regression.py` remains a synthetic offline harness fixture.
- No official Sec-ACE sweep was started or resumed.
- P6 and P7 remain PLANNED; this smoke run and its evaluation are not release evidence for a phase status change.
