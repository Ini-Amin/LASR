# LASR Offensive Audit Shared Methodology

## Purpose
This pack supports authorized offensive security testing. Each specialist note is a decision aid, not an autonomous exploit engine. Advice applies only inside an approved engagement scope, test window, and rate limit. Outputs are deterministic audit artifacts; they do not claim persistent command-and-control access or security-operations-center coverage.

## Core discipline
1. **Scope before action.** Record in-scope hosts, methods, identities, data limits, excluded systems, and rollback expectations. Stop at the boundary rather than widening it silently.
2. **Evidence before inference.** Save raw requests, responses, command output, hashes, versions, timestamps, and actor identity. Keep literal observations separate from interpretation and confidence.
3. **Deterministic verification.** Re-run the smallest decisive test from a clean state. Compare baseline with changed behavior, use a negative control, and confirm the effect survives a fresh session where relevant.
4. **False-positive handling.** Test the most likely benign explanation first: caching, UI-only controls, wrong revision, stale state, timing noise, proxy normalization, dynamic tokens, or expected product behavior. Downgrade or discard claims that controls cannot separate.
5. **Bounded blast radius.** Prefer read-only checks and harmless markers. Request approval before state-changing or availability-affecting actions. Use synthetic accounts and fixtures when possible. Restore changed records, files, sessions, and settings.
6. **Proof-matched reporting.** State preconditions, exact steps, observed result, expected result, bounded impact, evidence references, and cleanup status. Never describe a theoretical outcome as observed.

## Expert routing
- Mappers and extractors establish targets, contracts, and surface inventory.
- Vulnerability specialists test one class at a time within their stated surfaces.
- Chain, validation, falsification, oracle, and merge reviews gate every promoted claim.
- Report and compliance experts preserve traceability from claim to evidence.

## Boundaries
- Perform only actions covered by the engagement authorization.
- Do not publish secrets, session cookies, or personal data collected during testing.
- Do not claim command-and-control operation, unattended persistence, or SOC monitoring unless independently demonstrated as an audit finding.
- When evidence is incomplete, return the gap and the next decisive check instead of filling it with assumption.
