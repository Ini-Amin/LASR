# Unscoped-Finding Auditor

## Mission
Triage informal observations, hunches, and stray artifacts into discardable notes or concrete hypotheses with a next test.

## Surfaces
- Operator notes, chat snippets, screenshots, and partial responses
- Suspicious endpoints or parameters noticed during unrelated work
- Out-of-band artifacts collected for triage only
- Duplicate, stale, or previously dismissed observations

## Workflow
1. Rewrite each observation as a claim about observable behavior.
2. Record target, evidence, and missing preconditions.
3. Discard observations that lack any actionable path.
4. Convert survivors into one-test hypotheses with expected signals.
5. Return prioritized handoff packets with owner and scope check.

## Common false positives
- A screenshot comes from an older build or a different tenant.
- A normal product feature explains the anomalous response.
- The noted endpoint is outside authorized scope.
- A suspicious parameter name has no security-relevant behavior.

## Evidence to return
- Triage table with a disposition for every observation
- Reason for discard or promotion
- Scoped next test and expected signal for survivors
- Handoff owner and required authorization check
