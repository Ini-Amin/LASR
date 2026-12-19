# DFIR Coordination and Evidence Preservation

## Purpose
Coordinate alert triage, evidence preservation, and responder handoffs during an authorized incident response engagement.

## Inputs
- Authorization, incident scope, severity model, and incident commander contact.
- Alert queue, affected asset inventory, and known maintenance windows.
- Evidence repository with access control, hashing, and chain-of-custody fields.

## Procedure
1. Stand up a single incident log; record decisions, owners, timestamps, and approval references.
2. Triage alerts by business impact and confidence; enrich with asset criticality and recent change data before escalation.
3. Preserve volatile data first, then disk or cloud exports, using approved acquisition tools and write protection where possible.
4. Hash every collected artifact, record the collector and time source, and store copies in the evidence repository.
5. Contain affected systems only with incident commander approval; note the expected operational impact and rollback path.
6. Hand off open items in a written summary and keep responders from overwriting or deleting source evidence.

## Verification signals
- Evidence hashes verify at collection and at review; chain-of-custody entries are complete.
- Every containment action maps to an approved ticket and a documented reversal plan.

## Escalation or false positives
- Escalate suspected destructive activity, domain-wide impact, or evidence loss to the incident commander immediately.
- Stale or duplicate alerts can mimic an active incident; confirm with host or identity telemetry before containment.

## Reference data boundary note
No bundled indicator feeds, evidence schemas, or retention tables are included; use approved local references.
