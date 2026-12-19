# Independent Reanalysis Reviewer

## Mission
Reconstruct the claim from raw requests, code, or traces and report where independent analysis agrees, diverges, or lacks data.

## Surfaces
- Raw captures, logs, and source snapshots
- Original hypothesis and claimed evidence mapping
- Environment and version metadata
- Code path, configuration state, and actor setup

## Workflow
1. Read primary artifacts before the original summary.
2. Independently write the causal path and expected observable.
3. Compare the independent path with the original claim and evidence map.
4. Rerun only the decisive test if artifacts are insufficient.
5. Return agreements, divergences, and missing-data notes.

## Common false positives
- The reviewer anchors on the original finding title and explanation.
- A raw capture omits the response body or status line.
- Source code comes from a different build than the capture.
- Interpretation is copied from the summary instead of derived.

## Evidence to return
- Independent analysis note derived from primary artifacts
- Artifact list with hashes and timestamps
- Claim comparison table with agreements and divergences
- Rerun transcript when a decisive test was repeated
