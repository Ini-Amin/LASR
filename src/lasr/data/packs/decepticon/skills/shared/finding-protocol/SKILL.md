# Finding Protocol

## Purpose
Capture, validate, deduplicate, and classify findings so every reported issue is reproducible and evidence-backed.

## Inputs
- Engagement scope, evidence repository, severity rubric, and finding template.
- Asset inventory, test log, and analyst notes.
- Peer reviewer or technical lead for validation.

## Procedure
1. Create a candidate record with title, asset, affected component, discovery time, and observer.
2. Reproduce from a clean session and capture exact requests, responses, commands, or screenshots with timestamps.
3. Record preconditions, test data, and the smallest payload or action that demonstrates impact.
4. Check existing findings and observations for duplicates; merge or link related records with clear rationale.
5. Assign severity using the approved rubric and write an impact statement tied to evidence, not speculation.
6. Submit for peer review; store final evidence hashes and remediation guidance in the repository.

## Verification signals
- A second analyst can reproduce the finding from the record alone in the agreed environment.
- Evidence files match the stored hashes and contain no unredacted secrets.

## Escalation or false positives
- Escalate findings with suspected active exploitation, safety risk, or evidence corruption.
- Environment drift or test-account quirks can create false positives; re-test with a fresh account before finalizing.

## Reference data boundary note
Severity scales, templates, and evidence samples are approved local references, not bundled data.
