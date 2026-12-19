# Containment

## Purpose
Contain authorized security incidents with controlled actions that limit damage while preserving evidence and business continuity.

## Inputs
- Incident record, affected asset and identity inventory, and containment approval.
- Network, identity, endpoint, and cloud control procedures.
- Rollback contacts, maintenance window, and evidence storage.

## Procedure
1. Define containment objectives, scope, expected business impact, and success criteria with the incident lead.
2. Preserve volatile and key evidence before isolation when safe and approved.
3. Choose least disruptive controls: account lock or session revoke, host network isolation, firewall block, or key rotation.
4. Record each action, approver, timestamp, and affected system; avoid broad blocks without validation.
5. Verify containment using telemetry and controlled checks; monitor for adversary adaptation or re-entry.
6. Plan and test restoration, then remove temporary blocks only with approval and document changes.

## Verification signals
- Control state matches the containment ticket and the business owner confirms expected impact.
- Evidence remains accessible and preserved through containment.

## Escalation or false positives
- Escalate if containment fails, affects critical services, or tips off an active adversary in a way that increases risk.
- Stale blocks, cached credentials, and legitimate automation that needs restoration can create false positives; test with the owner before removal.

## Reference data boundary note
No control scripts, firewall lists, or response playbooks are bundled; use approved local procedures.
