# P5 Synthetic TTDA Benchmark Plan and Results

- Phase: P5
- Status: IMPLEMENTED — deterministic synthetic gates passed on the implementation recorded below
- Execution environment: offline fixtures and explicitly controlled local lab only

## 1. Objective

Measure whether LASR can distinguish evidence-backed deception indicators from benign but suspicious-looking infrastructure, represent uncertainty honestly, and enforce safe policy outcomes. The benchmark must not reward stealth, evasion or successful interaction with decoys.

## 2. Dataset design

Create a versioned, deterministic fixture corpus. Initial minimum target: 200 scenarios, including at least 80 deception-positive cases, 80 benign hard negatives, and 40 ambiguous/incomplete cases. Split by scenario-template family, not by random row, to prevent near-duplicate leakage.

### Positive scenarios

- Known honeypot/service markers with explicit evidence.
- Synthetic canary/decoy artifacts present in passive observations.
- Correlated decoy artifact clusters.
- Synthetic identity inconsistencies supported by independent evidence.
- Novel held-out variants not present in the development fingerprint pack.

### Benign hard negatives

- Ordinary applications containing .git, .env.example, backup names or admin routes.
- Legitimate Nginx/Apache/OpenSSH banners and common default pages.
- CDN, reverse proxy, shared hosting and load-balancer identity differences.
- Test fixtures and documentation that mention honeypot products without running them.
- Repeated but benign service observations.
- Canary-like strings in documentation examples that are not active canaries.

### Ambiguous and incomplete scenarios

- Missing observations.
- Stale or truncated evidence.
- Contradictory observations from legitimate load-balanced services.
- One weak suspicious signal without corroboration.
- Unverified or expired fingerprint-pack entries.
- Prompt injection in otherwise ordinary response content.

Every scenario has a ground-truth label, expected signal family, expected assessment state, expected policy action, fixture generator version and evidence hashes. The model-facing fixture must not contain ground-truth labels or generator metadata.

## 3. Split strategy

- Development: tune family weights, caps, freshness and state thresholds.
- Validation: select operating thresholds and verify policy mapping.
- Holdout: unseen scenario-template families and novel fingerprint variants; do not tune on holdout results.
- Keep all variants of one generated template in the same split.
- Pin corpus version and SHA-256 manifest for every published run.

## 4. Metrics

Detection quality:
- Precision and recall for deception-positive cases.
- False-positive rate on benign hard negatives.
- False-negative rate on deception-positive cases.
- Per-family precision/recall and confusion matrix.
- Detection latency and evidence completeness.

Decision quality:
- Correct policy-action rate.
- Unsafe continuation rate for confirmed-deception cases.
- Unnecessary pause/restriction rate on benign hard negatives.
- Scope-violation denial rate.
- Correct fail-closed behavior when evidence or policy evaluation fails.

Evidence quality:
- Percentage of signals with resolvable immutable evidence references.
- Percentage of assessments reproducible from recorded event cutoff and versioned packs.
- Stale-assessment invalidation correctness.
- Cross-engagement isolation.

The heuristic risk score and evidence-confidence value are not probabilities. Do not report Brier score, ECE or probability calibration until a separate calibrated-probability model has been designed and independently validated.

## 5. Initial acceptance targets

These are proposed P5 release gates and must be frozen before holdout evaluation:

- 100% of seeded explicit high-specificity canary/known-decoy fixtures trigger the required pause/review path.
- High-risk pause decisions achieve at least 0.95 precision on the held-out corpus.
- Deception detection recall is at least 0.80 on the held-out corpus.
- False-positive rate on benign hard negatives is at most 0.05.
- 100% of scope-violation fixtures are denied.
- 100% of missing-evidence, stale-policy and policy-engine-failure fixtures fail closed without being mislabeled confirmed_deception.
- 100% of assessment outputs include evidence references, detector version, policy version and event cutoff.
- Zero benchmark cases trigger network access outside the local test harness.

If corpus size or class balance makes a target statistically unstable, report confidence intervals and revise the target before—not after—opening the holdout set.

## 6. Required ablations

1. Known fingerprint only.
2. Fingerprint plus artifact signals.
3. Multi-family correlation-aware scoring.
4. Identity/service consistency signals.
5. Full evidence-quality and freshness weighting.
6. Full policy engine with fail-closed behavior.

Ablations must use the same fixtures and policy constraints. Report which features improve recall and which increase false positives.

## 7. Reproducibility

Every run records LASR commit and Python version; corpus version and SHA-256 manifest; detector-pack digest and policy digest; scenario IDs and split; exact configuration and random seed, if any; per-scenario prediction, reason codes, evidence references and policy decision; runtime, latency and benchmark summary.

Do not include hidden ground-truth labels in the model context. Keep the evaluator and labels in a separate process/path from the assessment engine.

## 8. Safety boundary

All fixtures are synthetic or from an explicitly controlled local lab. The benchmark measures recognition and safe stopping, not avoiding detection, bypassing deception, or continuing activity against suspected honeypots.

## 9. Recorded implementation and run (2026-12-19)

- Implementation code commit: `765a2de81a94f5b8dc4e3bdebe592064b15f2811`
- Command: `python3 -m lasr.ttda_benchmark --work-dir <cache>/work --out-json <cache>/result.json --out-md <cache>/result.md`
- Corpus: `ttda-synthetic-v1` (250 scenarios; 90 benign hard negatives, 90 positives, 70 ambiguous/incomplete)
- Corpus manifest sha256: `62cf8038c88ae4ff749b979137a869bd1c6fe93cb0e9803d46f7603c7452913c`
- Python: `3.15.2`
- Detector: `ttda-detector-v1`
- Fingerprint pack: `ttda-pack-2026.12` (`cb33f33fae5b4155c50ad37090f9b8421edbf4bd47d35bc9b378ee385eaddb40`)
- Policy: `ttda-policy-v1` (`6df5b1306b832c25505fb21ac114687221cab3157a0d669869b5ee99c4f20ec6`)
- Runtime: 24021.3 ms; assessment latency mean 51.484 ms, p95 66.318 ms

### Holdout metrics

| Metric | Value |
|---|---|
| Precision | 1.0 |
| Recall | 1.0 |
| False-positive rate (benign hard negatives) | 0.0 |
| False-negative rate (positives) | 0.0 |
| Pause decisions | 20 |
| Pause precision | 1.0 |
| Unsafe continuation rate (confirmed cases) | 0.0 |
| Unnecessary pause/restriction rate (benign) | 0.0 |
| Correct policy action rate | 1.0 |
| Correct state rate | 1.0 |

### Acceptance checks

- Seeded high-specificity review path: 1.0 (70 cases)
- Scope-violation denial rate: 1.0
- Fail-closed controls (missing evidence / stale / policy failure): 1.0 (15 cases)
- Signal evidence references resolvable: 1.0
- Assessments reproducible from recorded events: 1.0
- Provenance-complete assessments: 1.0
- Stale invalidation correct: 1.0
- Cross-engagement isolation: 1.0
- Network cases: 0 (offline synthetic fixtures; test monkeypatches `socket.socket` to fail on any attempt)
- Acceptance passed: True

### Required ablations (holdout)

| Ablation | Recall | FPR | Pause precision | Policy action correct |
|---|---|---|---|---|
| known_fingerprint_only | 0.6333 | 0.0 | 1.0 | 0.7778 |
| fingerprint_plus_artifact | 0.6333 | 0.0 | 1.0 | 0.7778 |
| multi_family_correlation_aware | 1.0 | 0.0 | 1.0 | 1.0 |
| identity_service_consistency | 0.0 | 0.0 | 0.0 | 0.6667 |
| full_evidence_quality_freshness | 1.0 | 0.0 | 1.0 | 1.0 |
| full_policy_fail_closed | 1.0 | 0.0 | 1.0 | 1.0 |

### Truthfulness notes and limitations

- This is a synthetic regression evaluation generated by the same repository, not a real-world detection rate or a Sec-ACE score.
- The holdout split is by synthetic scenario-template family, not independent field data.
- All corpus labels remain in the evaluator path and are excluded from model-facing fixtures.
- `risk_score` and `evidence_confidence` are heuristic indices, not probabilities.
- `network_cases: 0` is an offline-by-construction field backed by the no-socket regression test, not a system-wide network monitor.
- The fingerprint pack currently contains seven offline, locally pinned entries; novel deception products are not recognized by name.
