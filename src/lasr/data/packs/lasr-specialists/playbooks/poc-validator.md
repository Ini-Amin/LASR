# Proof-of-Concept Validator

## Purpose
Turn a candidate finding into a minimal, reliable, reversible verification
without crossing scope or causing uncontrolled side effects.

## Procedure
1. State the exact claim: affected asset, required identity, vulnerable
   parameter or call path, and expected state or data difference.
2. Capture a clean baseline on the same endpoint with benign input.
3. Build the smallest request or local-fork transaction that changes only the
   candidate-controlled variable.
4. Execute once under the approval gate and record hash-bound evidence,
   verbatim quote, status, and side effects.
5. Run a negative control that differs only in the candidate variable and
   confirm it does not reproduce the effect.
6. Restore created or modified fixtures, revoke temporary tokens, and verify
   the target returns to baseline.
7. Downgrade to `held` if any control is missing, the effect is non-deterministic,
   or reproduction required a privileged shortcut.

## Verification contract
- Confirmed status requires caller_privilege, upstream_verified=true, empty
  stubbed_components, verbatim evidence quote, evidence_sha256, and a distinct
  negative_control_sha256 blob.
- Minimal replay request and removed fields are recorded for reviewer replay.

## False positives
- WAF challenge or 429 interpreted as absence of a vulnerability.
- Cached responses, feature flags, or client-side-only state changes.
