# P5 TTDA Implementation — Discriminator Review

- Phase: P5
- Review type: adversarial in-session implementation review (not an independent external audit)
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Implementation code commit: `765a2de81a94f5b8dc4e3bdebe592064b15f2811`
- Date: 2026-12-19

This review checks the TTDA implementation against the P5 specification and design findings. It does not claim field detection accuracy, an independent security certification, or completed P6–P8 work.

## Artifacts reviewed

- `src/lasr/ttda.py` — typed observation/signal/assessment/decision models, pinned fingerprint pack, deterministic detectors and scoring, EventStore persistence, replay/staleness handling, policy engine, `TTDAGuard`.
- `src/lasr/ttda_benchmark.py` — deterministic 250-scenario corpus, template-family splits, metrics, controls, ablations, reproducibility manifest.
- `src/lasr/data/ttda_fingerprints.json` — offline seven-entry pack with provenance, review dates and tokens.
- `src/lasr/tools.py` — `ToolExecutor` consults an optional `TTDAGuard` before any handler and records `trust.policy.enforced`.
- `tests/test_ttda.py`, `tests/test_ttda_benchmark.py` — 27 hermetic tests.
- `docs/benchmarks/ttda-synthetic.md` — recorded benchmark run and results.

## Adversarial checks

| Question | Result | Evidence |
|---|---|---|
| Can a model or free-text response assign trust state or policy action? | No | State and action come from deterministic detectors/`TTDAPolicy`; prompt-injection-marked content is skipped as evidence. |
| Can missing/expired/unverified fingerprint data confirm deception? | No | Unverified/expired entries are downgraded to informational/low support; high-specificity confirmation requires operator verification or independent corroboration. |
| Can repeated or correlated observations inflate risk? | No | Signals deduplicate per family/correlation key and family caps bound contribution. |
| Can a scope violation, missing evidence, invalid input or policy exception continue activity? | No | All produce `assessment_error`/`deny` with empty allowed capabilities. |
| Can a missing authorization scope be matched by crafted observation metadata? | Fixed during review | P5-I2 below. |
| Can a stale decision grant a capability the policy did not authorize? | Fixed during review | P5-I1 below. |
| Can one engagement's observations alter another engagement's assessment? | No | Engagement/target qualification on events, queries, replay and guard lookups; isolation controls pass. |
| Can raw observations be mutated or redacted by assessment? | No | Only SHA-256 evidence references and derived events are written. |
| Does the benchmark leak labels/generator metadata into model-facing fixtures? | No | Checked at corpus generation and by test; evaluator rows remain outside fixtures. |
| Does the benchmark avoid network/decoy interaction? | Yes, offline by construction | Synthetic fixtures only; test monkeypatches `socket.socket` to fail on any attempt. |

## Findings

### P5-I1 — Stale guard allowed offline classes without policy-decision check

**Severity:** High
**Status:** Resolved

`TTDAGuard.check()` returned allowed for `source_read`/`local_analysis` whenever an assessment was stale, before verifying that the latest policy decision matched the assessment and included the capability. A caller whose authorized classes excluded offline reads could therefore receive an allowed result from the guard.

**Resolution:** The guard now requires a matching policy decision, restricts stale assessments to `OFFLINE_CLASSES`, and also requires the capability to be present in `decision.allowed_capability_classes`. Added `test_stale_guard_does_not_grant_unauthorized_offline_capability` and re-ran the P5 guard tests.

### P5-I2 — Missing authorized scope used a claimable sentinel

**Severity:** High
**Status:** Resolved

When `authorized_scope_refs` was empty, `assess()` substituted the literal sentinel `"__missing_scope__"`, so a crafted observation carrying that scope reference would pass validation instead of failing closed.

**Resolution:** Missing authorized scope now sets `scope_violation` directly without inventing a sentinel. Added `test_missing_authorized_scope_fails_closed`. The existing scope-violation controls still deny with empty capabilities.

### P5-I3 — Guard wiring is opt-in

**Severity:** Medium
**Status:** Accepted

`ToolExecutor` enforces TTDA only when the caller supplies `ttda_guard`; `HuntEngine`/CLI team workflows do not automatically create assessments or attach a guard. This is an integration gap for automatic runtime protection, not a privilege grant: without a configured guard, existing authorization checks continue to operate, and the guard cannot expand them.

**Acceptance rationale:** P5 delivers the deterministic engine, persistence, policy, guard and enforcement hook with explicit tests; default runtime integration is left to later orchestration work and is recorded as a release limitation.

### P5-I4 — Synthetic benchmark is a regression gate, not field accuracy

**Severity:** Medium
**Status:** Accepted

The 250 scenarios are generated deterministically by the repository and align closely with the detector rules. The 100% holdout metrics show internal consistency and regression safety only; they do not establish detection rates against real honeypots or unknown products.

**Acceptance rationale:** The specification explicitly requires a local synthetic benchmark with hard negatives, holdout template families and reproducible controls. The docs state the limitation and do not report calibration/probability metrics.

### P5-I5 — Finite offline fingerprint pack

**Severity:** Medium
**Status:** Accepted

The built-in pack has seven verified product entries (`OpenCanary`, `Cowrie`, `Dionaea`, `Glastopf`, `Heralding`, `Snare`, `Conpot`). Unknown or modified products will not trigger a known-fingerprint signal; they may remain `no_material_indicator`/`insufficient_evidence` unless other families or operator verification supply evidence. Absence of a signal is not treated as proof of safety.

**Acceptance rationale:** P5 explicitly prohibits runtime feeds and requires pinned local provenance. Pack updates require explicit review and version changes.

### P5-I6 — `network_cases: 0` is asserted by construction

**Severity:** Low
**Status:** Accepted

The benchmark reports zero network cases as an offline-by-construction field, not from a system-wide network monitor. The test suite monkeypatches `socket.socket` to raise during `run_benchmark`, which verifies no socket attempt occurs in that execution path.

**Acceptance rationale:** Suitable for the local synthetic gate; no external collection is implemented by P5 code.

### P5-I7 — EventStore internals used for queries

**Severity:** Low
**Status:** Accepted

`TTDAEngine` reads event rows through the store's SQLite connection (`store._db`) rather than a public query API. This couples TTDA to EventStore internals and should be cleaned up if the store interface changes.

**Acceptance rationale:** EventStore and TTDA ship together in this repository; behavior is covered by persistence/replay/isolation tests.

## Verification evidence

- `python3 -m pytest tests/test_ttda.py tests/test_ttda_benchmark.py --basetemp=<cache>`: **27 passed**.
- Full repository `python3 -m pytest --basetemp=<cache>` (proxy variables unset for loopback tests): **563 passed, 1 skipped** in 233.38s locally.
- `node --test tests/*.test.mjs`: **20 passed, 0 failed**.
- `python3 -m lasr.ttda_benchmark ...`: acceptance passed; holdout precision/recall 1.0, FPR 0.0, pause precision 1.0; manifest `62cf8038c88ae4ff749b979137a869bd1c6fe93cb0e9803d46f7603c7452913c`.
- `python3 -m lasr.release_gate`: PASS for the then-current PLANNED P5 declaration before the release record is added.
- `python3 benchmarks/report_privacy.py`: 48/48 cases passed.
- Full repository pytest and CI evidence are tracked in the P5 release record once CI completes for the implementation revision.

## Limitations carried into the release record

- In-session review only; no independent audit or real-world benchmark.
- Guard activation is opt-in and not yet wired into default hunt orchestration.
- Synthetic benchmark results cannot be generalized to field detection performance.
- Seven-entry offline fingerprint pack; no runtime feed or automatic updates.
- Heuristic scores are not calibrated probabilities; no probability metrics are claimed.
- No new external collection or decoy interaction is added by P5.
