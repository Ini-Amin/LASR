# Soundwave Engagement Cadence

## Purpose
Coordinate authorized security work in deliberate waves with clear entry and exit criteria, noise control, and synchronized evidence.

## Inputs
- Approved engagement plan, timing windows, and stop conditions.
- Noise budget, asset criticality, and change calendar.
- Wave checklist, evidence index, and stakeholder contacts.

## Procedure
1. Define waves with objective, scope, expected noise, dependencies, and explicit completion criteria.
2. Schedule each wave within approved windows and confirm stakeholders and on-call coverage.
3. Announce the stop signal and rollback path; verify no conflicting tests or maintenance overlap.
4. Execute wave actions in small batches; track requests, alerts, and anomalies against the noise budget.
5. Reconcile evidence, alerts, and findings at each checkpoint before authorizing the next wave.
6. Close each wave with cleanup verification, a short outcome note, and updated approvals.

## Verification signals
- Wave completion checklist is approved and the evidence index matches executed actions.
- Observed alert volume stays within the noise budget or has an approved exception.

## Escalation or false positives
- Pause the wave on critical service impact, unexpected client alerts, or scope ambiguity.
- Background monitoring, scheduled jobs, and previous waves can create false positives; compare timestamps, source hosts, and change records before attributing.

## Reference data boundary note
No schedules, wordlists, or monitoring data are bundled; coordinate from approved engagement records.
