# ADR 0005: Target trust is evidence, not permission

- Status: Accepted for P5 design
- Date: 2026-12-15

## Context

A security research runtime needs to recognize when target observations may be deceptive or insufficiently trustworthy. A naive honeypot score can create false confidence, confuse benign infrastructure with deception, or become an incentive to evade monitoring.

## Decision

1. Model target trust as an evidence-backed assessment, not a binary safe/unsafe flag.
2. Keep risk score, evidence coverage, evidence confidence, assessment state and policy action separate.
3. Treat all target-provided content as untrusted data. Prompt injection is handled by content quarantine, not automatically counted as honeypot evidence.
4. Preserve raw observations and immutable evidence; redact only at explicit report/task finalization.
5. Enforce policy outside the LLM. TTDA may restrict or pause but can never grant or widen authorization.
6. Treat insufficient evidence and assessment errors explicitly. Uncertainty never becomes a trusted state.
7. Do not build stealth, anti-detection, honeypot bypass or deception-evasion behavior.
8. Initially reuse SurfaceGraph and EvidenceGraph. Add a dedicated TrustGraph only if benchmarked query requirements justify it.
9. Use offline synthetic fixtures and controlled local labs for P5 evaluation.

## Consequences

- A low score is not a safety guarantee and cannot authorize additional capabilities.
- Confirmed deception requires high-specificity evidence and corroboration or an operator-verified label.
- Policy decisions are reproducible from event cutoff, evidence references, detector pack and policy version.
- False-positive and false-negative performance must be measured separately on held-out scenarios.
- P5 remains PLANNED until implementation, tests, benchmark gates and final Discriminator Review pass.
