# Ground-truth evaluation, not synthetic activation

## Correction to the earlier A/B benchmark

[The first comparison](../owasp-benchmark.md) used self-authored loopback vulnerable-response oracles. It measured how many generic candidates exercised those sinks. That is useful for bounded transport regression, but **it is not a valid measure of vulnerability-detection precision/recall or the success of LASR as a security framework**. Its whole-pack sensitivity figure must not be used as an OWASP score.

The replacement goal is **correct discovery on a real, independently labelled application**, with vulnerable and safe cases, exact class/case mapping, positive demonstrations and retained negative controls.

## Principles enforced here

A measurement is inadmissible if:
- the application cannot start or the ordinary vulnerable endpoint's baseline is not healthy;
- evidence consists only of HTTP 200, reflection or a database error string;
- a safe labelled case is dropped from the denominator, or a mismatch is renamed as a true positive;
- an evaluator authors the expected predicate and then calls its own interpretation ground truth;
- a failed request/control is omitted to improve a percentage.

See [engineering principles](../engineering-principles.md) for project/subsystem success metrics and the research gates for each subsequently proposed idea.

## Data actually used

- Target: [OWASP Benchmark Java](https://github.com/OWASP-Benchmark/BenchmarkJava), repository commit `67d02cba2a29c55ad04dc8f721a178b96cc51204`.
- Ground truth: its `expectedresults-1.2.csv` with **2,740 labelled cases** plus header (sha256 `1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1`).
- The project README describes a real runnable application and separately implemented scorecards. Project metadata is not itself independent proof of a run, so we still recorded the target response and baseline through `HarnessAdapter`.
- Transport was the real LASR HTTP observation pipeline, with a file-backed `EventStore`, a fresh run/intent and a lease claim token for the observations. Tokens are not retained in report artifacts.
- Cert trust used `lab_tls_ca_file`, limited to HTTPS loopback, with real certificate-chain and hostname validation. It does not switch off TLS verification. Since the bundled lab private-certificate fixture was expired from 2015, the target's lab-only keystore was replaced with a temporary localhost/SAN fixture; no servlet or expected result was changed.

## First independently verified subset

Two labelled cases plus one baseline passed offline validation of the saved real responses:

| Observation | Actual response/effect | Evidence |
|---|---|---|
| `BenchmarkTest00026`, benign `x` | HTTP 200; `Your results are:` with zero known fixture user rows | `sha256:4b1b276f…` |
| `BenchmarkTest00026`, `' OR '1'='1` | HTTP 200; `Your results are:` with **User01, User02, User03, foo** | `sha256:70d1cc94…` |
| `BenchmarkTest00430` (independently label `false`), identical injection | HTTP 200; returns zero such rows | `sha256:fe4d5334…` |

These are the names bundled in the intentionally vulnerable OWASP fixture, not production user records.

The verifier rejects wrong servlet paths, non-200 responses, missing baseline/positive/safe results, actual positive data not in the expected response, and evidence/request hash mismatches. It then reported:

| Metric | This selected subset only |
|---|---:|
| TP | 1 |
| FP | 0 |
| FN | 0 |
| TN | 1 |
| Precision | 1.0 |
| Recall/TPR | 1.0 |
| FPR | 0.0 |

**These percentages apply to one vulnerable and one safe SQL-injection case, not all 504 SQLi cases, all 2,740 labels, or the whole security framework.** It is a working baseline/ground-truth gate, not an OWASP Benchmark suite score.

Artifacts: `artifacts/owasp-official/observation-samples.json` captures the exact stored HTTP observations and label/source revisions; `/tmp/lasr-client-artifacts/verified-official-proof.json` is the independent saved-event verification. The transient local evidence DB is not a necessary input to read the saved observations.

## Current limits, explicitly unresolved

- The clone/relaunch iteration exposed deployment/network flakiness: later cases returned 404/`HTTP 000` or HTTP 500, and baseline readiness was not always reproduced. Those outcomes are **not converted into negative-control TN** and not used to promote a better score.
- A revision of a checkout is not enough reproducibility. Freeze the *entire* app image (real application bytes, JDK, database, dependencies, runtime and expected result file) before a broad measurement run. Maven dynamic dependency resolution is not an immutable benchmark environment.
- Do not apply the saved successful positive case as evidence that the current fresh app instance still returns the same result. A fresh evaluation must be run again, while pinning the application image and claim/scoping contract.
- Both current evaluator cases use SQLi. An actual top-level project scoreboard cannot be assembled from one case. There is no claimed general full-OWASP or agent-level detection score yet.
- The old payload A/B can remain as a narrow regression diagnostic of what candidates reach my specialized synthetic endpoints. It must not be conflated with accuracy at finding real vulnerabilities.

## Repeatable pieces now in the repository

- `scripts/owasp_benchmark_score.py`: validate real official labels and exact servlet/classification evidence; report TP/FP/FN/TN and control mismatches, not untrusted guesses.
- `scripts/verify_recorded_pilot.py`: independently verify a saved positive/negative proof against the immutable official labels and exact response effects.
- `scripts/owasp_lab_pilot.py`: bounded live driver through `HarnessAdapter`. It marks a run **invalid** if baseline is not HTTP 200 rather than counting a server failure as a useful negative result.
- `tests/test_owasp_ground_truth.py`: correctness including treating a wrong true-case class as both FP and FN, uncorroborated positive claims and absence of observations.
- `tests/test_lab_tls.py`: trusted local lab CA that really exercises TLS certificate failures and success; no non-loopback relaxation.
- `docs/engineering-principles.md`: gates for subsystem correctness, deploy-time measurements, research ideas and what is still not measured.

## Next steps only if their grounds are checked

1. Freeze/rebuild an actual official Benchmark application image with tested startup readiness and database init; do not silently swap its gradation/target. Test both safe and labelled vulnerable HTTP requests before scoring.
2. Increase selected cases by actual supported transport parameter shapes instead of stampeding all 922 cards through a URL. Scoring must encode each parameter's actual method/header/query/cookie name and body type. `expectedresults-1.2.csv` alone is not permission to assume a request shape.
3. Include a materially sized true and false case set for each supported vulnerability class before rating active detection. Keep a separate orchestrator-level experiment for event/mutation/report accuracy. Never report a malformed/missing request as a vulnerability miss caused by LLM policy.
4. Only then compare the original corpus to the enriched corpus with the same frozen cases, invocation shape, raw evidence and probabilities; pack cardinality or activated synthetic sinks are not the test of improvement.
5. Finish native resolver/adapters for the vendor packs' omitted static router/dependency behaviors; document where the current manifest exposes copied text without turning it into a working graph. A good repo score exercises that graph end-to-end with selected expected routes and dependency closures rather than file counts.
