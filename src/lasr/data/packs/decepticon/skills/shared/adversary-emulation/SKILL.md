# Adversary Emulation

## Purpose
Test detection and response against plausible adversary behavior within a written scope and safety envelope.

## Inputs
- Approved scope, threat-profile hypotheses, and success criteria.
- Detection catalog, telemetry owners, and known benign admin activity.
- Stop conditions, maintenance windows, and rollback contacts.

## Procedure
1. Choose a small set of behaviors tied to the threat profile and expected telemetry.
2. Map each behavior to source telemetry, alert rule, and response playbook before execution.
3. Run dry-run or low-impact variants to validate access, logging, and rollback.
4. Execute behaviors atomically with an action log, source host, timestamp, and operator.
5. Capture alerts, missing telemetry, and analyst decisions without changing production data unless approved.
6. Restore state and reconcile emulation artifacts against the cleanup checklist.

## Verification signals
- Each behavior produces a traceable telemetry record or a documented visibility gap.
- Cleanup evidence shows no residual test accounts, scheduled tasks, or processes.

## Escalation or false positives
- Pause if emulation causes a real outage, triggers a client-wide response, or overlaps another test wave.
- Benign administrator activity can appear as emulation residue; correlate host, user, and change tickets before claiming persistence.

## Reference data boundary note
Threat profiles and telemetry mappings are supplied by the engagement; no external feeds are bundled.
