# Live OWASP smoke run

- Date: 2026-12-19
- Base commit: `bb363d1` with uncommitted Task D/E changes in the working tree
- Target: OWASP Juice Shop container `bkimminich/juice-shop:latest` (image digest `sha256:c8288fd89be5f223479806211603c3de10c62fc650bba101772f2aef5abeef0d`), published on `http://127.0.0.1:3000`
- Provider: OpenRouter profile using `nvidia/nemotron-3.5-lightning:free` through an API key supplied by environment variable; no API key is stored in the repository or provider profile
- Scope: single bounded smoke hunt in team mode, one worker, read-only reconnaissance goal. This is an integration smoke test, not a Sec-ACE benchmark, not a vulnerability discovery score, and not a cross-model quality comparison.

## Command shape

```bash
export OPENROUTER_API_KEY=...
lasr hunt --provider openrouter-smoke \
  --model nvidia/nemotron-3.5-lightning:free \
  --target http://127.0.0.1:3000 \
  --goal "Inspect the OWASP Juice Shop target with two bounded GET requests only: fetch / and /rest/admin/application-version, then use add_note kind=fact with the verbatim version response as quote and the exact evidence_sha256 from the version request tool result. Do not search the trace, do not attempt exploitation, and do not claim verified findings." \
  --db /tmp/opencode/lasr-smoke2/lasr.db \
  --workspace /tmp/opencode/lasr-smoke2/ws \
  --mode team --workers 1 --max-rounds 2 \
  --max-tool-calls 16 --max-tool-calls-per-intent 6 \
  --max-llm-calls 16 --max-cost-usd 0.25 --llm-timeout 90 \
  --no-reviewer --codemode off --approval-mode auto --timeout 300
```

## Observed result (run `63efa976fbb5`)

- Process exit code 0; summary status `budget_llm_calls` after 16 LLM calls, 12 tool calls, 2 completed intents, 4 facts, 0 confirmed findings, 1 held finding.
- Real HTTP tool results recorded `GET /rest/admin/application-version` as status 200 with body `{"version":"20.5.0"}` and evidence hash `7e6fb104bfba741e28268687dd8ac8c237d8f955699e3e353b3b51034d25cb8a`.
- The recorded finding carried `source_refs: ["surface_mapping"]`, `claimed_status: "unverified"`, `claimed_confidence: 0.95`, and was held by the verifier with `held_reason: "needs verified=true with concrete evidence and verification_method to be confirmed"`.
- Token accounting reported `status: "provider_reported"` with 16 provider-reported calls and estimated calls 0. The tokenizer remains the honest `char/4-approx` default for pre-call estimates; the ledger records estimate deltas against provider usage.
- Knowledge routing selected `surface_mapping` twice; no `fetch_source` or `knowledge_retrieve` call fetched hash-verified chunks, so `sources_fetched` is 0.
- An earlier run `ae0a3fb2d242` with a 10-call cap also recorded a fact containing the same version response and evidence hash. Two `add_note` attempts in that run were rejected by evidence gates (`quote_not_in_evidence` and `evidence_metadata_mismatch`) before a valid quote was accepted.

## Defect found during inspection and fixed

The run summary initially reported `citation_correctness: 1.0` and `unique_cited_fetched_sources: 1` even though `sources_fetched` was 0: the finding cited `surface_mapping`, which had been routed but never fetched. `citation_metrics` in `src/lasr/knowledge_evaluation.py` treated routed selections as fetched aliases. It now resolves citation references only against sources with a `knowledge.source_fetched` event, and a regression test in `tests/test_task_de_evaluation.py` covers routed-but-unfetched citations. The historical run summary above is left as observed; the fix makes a fresh run report citation correctness 0.0 in this situation.

## Limits

- One local OWASP target and one free shared-pool model. The run stopped on the LLM call budget before the planner concluded.
- No live provider cross-model capability matrix was run; `verification/cross_model_regression.py` remains a synthetic offline harness fixture labeled as such.
- No official Sec-ACE sweep was started or resumed.
- P6 and P7 remain PLANNED; this smoke run is not release evidence for a phase status change.

A second bounded run with live knowledge and model evaluation metrics is documented in [owasp-live-eval.md](owasp-live-eval.md). A five-target bounded read-only single-mode smoke (DVWA, bWAPP, Mutillidae, Juice Shop, WebGoat) on commit `a2a5fcd` is documented in [live-smoke-lab-targets.md](live-smoke-lab-targets.md).
