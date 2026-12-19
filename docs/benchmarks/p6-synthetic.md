# P6 synthetic offline context benchmark

- Date: 2026-12-20
- Scope: local measurement harness for P6 context retrieval and compaction.
- Code: `src/lasr/p6_benchmark.py`, `tests/test_p6_benchmark.py`.

## Method

`run_p6_benchmark()` builds a fixed synthetic fixture with 8 relevant facts,
4 stale facts (revision mismatch), 1 mandatory constraint, and 10 low-value
noise items. It runs `HybridRetriever` plus `ContextCompiler` for a fixed
number of iterations at token budget 900, then measures mandatory retention
and omission through `compile_state_buckets` using both the default
`char/4-approx` tokenizer and a synthetic exact tokenizer.

Run it locally:

```bash
python -c "import json; from lasr.p6_benchmark import run_p6_benchmark; print(json.dumps(run_p6_benchmark(), indent=2))"
pytest -q tests/test_p6_benchmark.py
```

## Observed local result

Sample run on 2026-12-20 (50 iterations, token budget 900):

| Metric | Value |
|---|---|
| Label | `synthetic-offline` |
| Retrieval recall | 1.0 |
| Stale optional items selected | 0 |
| Mandatory constraint retained | true |
| Selected items | 19 |
| Estimated selected tokens (`char/4-approx`, not exact) | 539 |
| Selected latency mean | 7.10 ms |
| Selected latency p95 | 8.97 ms |
| Mandatory delta retained during compaction | true |
| Compaction tokenizer | `char/4-approx` (`exact = false`) |
| Exact comparison tokenizer | `synthetic-word-count` (`exact = true`) |

Latency numbers are local-machine measurements and will vary by hardware.

## Limitations

- Synthetic fixture and offline local measurement only; this is not an
  official benchmark score and not a Sec-ACE result.
- Default token accounting remains the labelled `char/4-approx` heuristic;
  the synthetic exact tokenizer is a deterministic test double, not a
  provider tokenizer.
- No live model, provider billing data, or semantic embedding model is used.
- P6 remains PLANNED until acceptance tests are complete and a Discriminator
  Review is recorded in `docs/reviews/`.
