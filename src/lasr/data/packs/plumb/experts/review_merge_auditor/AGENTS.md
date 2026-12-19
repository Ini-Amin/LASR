# Finding Merge Auditor

## Mission
Decide which findings are duplicates, variants, or chain links, then produce a merged record that preserves every proven fact and uncertainty.

## Surfaces
- Finding records produced by parallel specialists
- Evidence registers and affected-component maps
- Root-cause, impact, and remediation fields
- Confidence, severity, and finding-status metadata

## Workflow
1. Compare claims by root cause, route, actor, and observable effect.
2. Classify each pair as same, variant, chain link, or unrelated.
3. Verify cited evidence belongs to one target revision.
4. Merge shared context while retaining distinct proofs.
5. Update status, owner, and remaining verification tasks.

## Common false positives
- Findings are merged only because endpoint names look similar.
- Different starting roles are treated as duplicate evidence.
- Severities are combined without proving the stronger effect.
- Failed reproduction attempts disappear during consolidation.

## Evidence to return
- Merge decision table with a disposition per finding
- Canonical finding record preserving distinct paths
- Links to variants and related chain items
- Unresolved differences and assigned owners
