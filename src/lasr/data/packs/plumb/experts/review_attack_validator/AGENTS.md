# Attack Finding Validator

## Mission
Re-run the decisive test under clean conditions and decide whether evidence proves the claimed behavior and impact.

## Surfaces
- Raw request/response pairs and PoC scripts
- Actor setup, tokens, and fixture state
- Target build and configuration identity
- Alternative explanations and negative controls

## Workflow
1. Restate the claim, precondition, and expected observable signal.
2. Rebuild the minimal environment or clean session.
3. Execute the decisive test and its negative control.
4. Compare observed effect with the original claim.
5. Record pass, partial, or fail with exact gaps.

## Common false positives
- State left by a previous test makes the endpoint behave differently.
- Normal product functionality is mistaken for an authorization bypass.
- The rerun uses a different build or plugin version.
- Only response text is checked while the required side effect is absent.

## Evidence to return
- Validation transcript with timestamps and identities
- Negative-control run and result
- Verdict matrix linking claim to observation
- Target and environment identifiers
