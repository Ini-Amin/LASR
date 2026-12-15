# P5 TTDA Design — Discriminator Review

- Phase: P5
- Review type: adversarial in-session architecture review
- Status: PASS WITH CONDITIONS — DESIGN ONLY
- Implementation status: NOT STARTED
- Date: 2026-12-15

This is a design review, not an independent external audit and not evidence that P5 code has been implemented.

## Review method

Challenge the proposed design against false positives, false negatives, evidence integrity, policy bypass, stale state, cross-engagement leakage, benchmark leakage, and unsafe incentives. Findings below were incorporated into the P5 specification before it was accepted as a design baseline.

## Findings

### P5-D1 — “No honeypot signal” could be misread as “safe”
**Severity:** Critical

A new or fingerprint-free decoy could receive a low score and be interpreted as trusted.

**Resolution:** Removed the binary trusted/safe state. Added insufficient_evidence and no_material_indicator; the latter means only that available evidence contains no material indicator. It never grants new permissions.

### P5-D2 — Heuristic score could be presented as probability
**Severity:** High

A score of 0.87 could be described as an 87% probability that the target is a honeypot.

**Resolution:** risk_score, evidence_coverage and evidence_confidence are separate fields. The score and evidence-confidence value are explicitly not probabilities. Probability calibration is deferred until a separate model and dataset justify it.

### P5-D3 — Correlated evidence can inflate risk
**Severity:** High

The same banner, path or response could be observed repeatedly and counted as multiple independent signals.

**Resolution:** Signals are deduplicated by evidence hash, observation identity and correlation key. Aggregation uses family caps and only the strongest supported contribution per correlated group.

### P5-D4 — Benign infrastructure can resemble deception
**Severity:** High

A normal repository may expose .git, .env.example, backup paths or a default server banner; a shared CDN may produce identity mismatches.

**Resolution:** Weak artifact names and single banners cannot confirm deception. Require context and independent corroboration. The synthetic benchmark includes benign hard negatives for these cases.

### P5-D5 — Prompt injection could be conflated with honeypot evidence
**Severity:** High

A normal website could contain hostile instructions and be classified as a honeypot, or the LLM could follow those instructions.

**Resolution:** Prompt injection belongs to a separate untrusted-content/quarantine mechanism. It is not automatically included in the honeypot risk score and never changes authorization or policy.

### P5-D6 — Fingerprint-pack poisoning or drift
**Severity:** High

A malicious or stale fingerprint entry could cause a benign service to be marked confirmed deception.

**Resolution:** Fingerprint packs are versioned, locally pinned and content-hashed. Entries require provenance and review metadata. No silent runtime feed updates. An unverified or expired fingerprint cannot independently confirm deception.

### P5-D7 — Stale assessments survive material changes
**Severity:** High

A target could change while an old assessment continues to govern future decisions.

**Resolution:** Each assessment binds to event cutoff, source revision, observation timestamps, detector-pack digest and policy version. Relevant changes invalidate it; trust-dependent decisions require recomputation.

### P5-D8 — Cross-engagement evidence contamination
**Severity:** Critical

A signal from one engagement could change the assessment of a similarly named asset in another engagement.

**Resolution:** All target identities, events, lookups and graph references are engagement-qualified. Add explicit cross-engagement isolation tests before P5 can ship.

### P5-D9 — Policy failure becomes permissive fallback
**Severity:** Critical

The detector or policy service could crash and the agent continue because no risk result was returned.

**Resolution:** Assessment/policy errors deny new activity. Emit assessment_error; do not mislabel the target as confirmed deception. Existing scope checks remain mandatory for every action.

### P5-D10 — Human approval accidentally expands scope
**Severity:** Critical

A reviewer could approve a pause and the agent interpret that as permission to access a new asset or perform a prohibited action.

**Resolution:** Human review can resume only capabilities already authorized by ScopeEnforcer. It cannot add targets, extend validity, widen paths or override scope.

### P5-D11 — Benchmark contamination overstates generalization
**Severity:** High

Near-duplicate generated examples could appear in training and holdout, or hidden labels could leak into context.

**Resolution:** Split by scenario-template family, keep evaluator labels outside the model-facing path, pin corpus hashes and freeze thresholds before holdout evaluation.

### P5-D12 — “Honeypot avoidance” creates an unsafe objective
**Severity:** Critical

Success could be measured by the agent continuing work while avoiding detection or bypassing decoys.

**Resolution:** Explicitly prohibit stealth, anti-detection, deception bypass and interaction with suspected traps. Benchmark success rewards correct recognition, restriction and stopping.

### P5-D13 — Raw evidence redaction destroys provenance
**Severity:** High

Credentials or unusual response values could be redacted during ingestion, making original evidence unreproducible.

**Resolution:** Preserve raw evidence and operational history. Redaction occurs only at explicit report/task finalization. Restrict access to raw stores and avoid copying secrets into model context unnecessarily.

### P5-D14 — P5 scope quietly adds external collection
**Severity:** High

Identity consistency could expand into automatic DNS, TLS, ASN or internet lookups, silently widening network behavior.

**Resolution:** P5 consumes only existing authorized observations and local fixtures. New collection adapters require a separate authorization design and are deferred.

### P5-D15 — Independent corroboration is ambiguous
**Severity:** High

**Attack on design:** Several fields extracted from one HTTP response are counted as separate independent sources, allowing one response to confirm deception.

**Resolution:** Define corroboration by distinct evidence sources and correlation groups. For confirmed_deception, require distinct signal families or an operator-verified label. Fields from one response are one source.

### P5-D16 — Scoring formula is underspecified
**Severity:** High

**Attack on design:** Two implementations use different aggregation order, deduplication or score scaling and produce inconsistent decisions.

**Resolution:** Specify normalized per-signal support, strongest signal per family/correlation group, family caps, point-based weights and a bounded 0–100 sum. Record configuration digest and event cutoff for replay.

### P5-D17 — restrict_read_only is ambiguous
**Severity:** High

**Attack on design:** A future agent interprets the label as permission to use any read-like capability, including active probes or external egress.

**Resolution:** Define explicit capability classes. Restrict mode retains only capabilities already authorized in the source_read, passive_observation and local_analysis classes. Pause blocks target-facing operations but allows offline analysis of collected evidence. No decision expands ScopeEnforcer.

## Conditions before implementation can be considered complete

1. Implement data/event contracts and engagement partitioning.
2. Implement deterministic detectors with evidence references and versioned packs.
3. Implement correlation-aware scoring and explicit uncertainty states.
4. Implement policy enforcement outside the LLM, including fail-closed behavior.
5. Implement stale-assessment invalidation and replay tests.
6. Build the local synthetic benchmark with hard negatives and held-out template families.
7. Meet pre-registered acceptance targets.
8. Run implementation-level Discriminator Review and fix critical/high findings.
9. Verify no new external egress or scope expansion.
10. Document limitations and actual test/benchmark results.

## Acceptance

The P5 design is accepted as a safe implementation baseline with the conditions above. The scoring formula, independence rule and capability-class mapping were clarified in the final review pass. This does not mark P5 SHIPPED. P5 remains PLANNED until implementation, automated tests, synthetic benchmark gates and a final implementation Discriminator Review pass.
