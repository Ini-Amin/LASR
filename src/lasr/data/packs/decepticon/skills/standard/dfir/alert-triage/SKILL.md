# Alert Triage

## Purpose
Triage security alerts accurately under incident response authorization and decide whether deeper investigation or containment is needed.

## Inputs
- Alert data, detection rule, affected asset and identity context, and recent change records.
- Asset criticality, threat intelligence excerpts, and incident severity policy.
- Evidence storage, ticketing system, and on-call contacts.

## Procedure
1. Record alert source, rule identifier, timestamp, raw event, and detection confidence.
2. Enrich with asset ownership, business criticality, user activity, and known maintenance or test windows.
3. Check related alerts and telemetry across endpoint, identity, network, and cloud within a limited window.
4. Classify as true positive, benign true positive, false positive, or needs investigation; state the rationale.
5. Preserve raw evidence and create or update the incident record with timeline entries.
6. Recommend next steps: monitor, tune rule, escalate, or contain with approval.

## Verification signals
- Triage decision cites specific telemetry, not just the alert title.
- Evidence is preserved before any host or account change.

## Escalation or false positives
- Escalate high-confidence active compromise, privileged account misuse, or destructive activity immediately.
- Administrative scripts, vulnerability scanners, backups, and stale alerts are common false positives; verify change tickets and process lineage.

## Reference data boundary note
No threat feeds, rule packs, or asset databases are bundled; use approved local sources.
