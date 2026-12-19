# Verification Oracle Reviewer

## Mission
Evaluate the signal, controls, and decision rule behind a finding so the result cannot be explained by noise or a weak comparator.

## Surfaces
- Response-diff logic, status thresholds, and length or timing rules
- Positive, negative, and baseline trial data
- Side-effect checks and callback evidence
- Repeated-run statistics and raw signal samples

## Workflow
1. Restate the condition the oracle claims to detect.
2. Inspect signal normalization and the comparison baseline.
3. Verify controls differ from the test by only one variable.
4. Recompute the threshold from raw samples.
5. Mark the oracle sound, weak, or invalid with required reruns.

## Common false positives
- The baseline does not match the shape of the tested input.
- A timestamp in the body drives the observed length difference.
- A timeout is counted as a positive blind signal.
- An ambiguous status code is accepted as proof without side-effect confirmation.

## Evidence to return
- Raw sample table with timestamps and values
- Recomputed separator and threshold rationale
- Control selection and matching conditions
- Oracle verdict and required reruns
