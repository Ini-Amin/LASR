# Cloud Incident Response

## Purpose
Respond to authorized cloud incidents by preserving provider evidence and containing identity, data, and compute impact.

## Inputs
- Approved cloud accounts, incident scope, provider read-only audit access, and support contacts.
- Identity, key, storage, network, serverless, and audit log inventories.
- Evidence bucket, legal hold, and containment approvals.

## Procedure
1. Confirm account boundaries and incident lead; preserve audit logs and relevant resource metadata.
2. Investigate identity activity, API calls, key creation, federation, and privilege changes.
3. Inspect public storage, snapshots, images, serverless functions, and network changes for persistence or exposure.
4. Contain with least disruption: disable compromised keys or sessions, restrict roles, isolate resources, and preserve copies.
5. Collect logs, configuration exports, and snapshots with hashes and chain-of-custody records.
6. Verify containment, rotate credentials, remove unauthorized resources, and document provider coordination and gaps.

## Verification signals
- Containment actions appear in audit logs and affected resources show the expected state.
- Evidence exports verify hashes and cover the incident window within provider retention.

## Escalation or false positives
- Escalate organization-wide identity compromise, data exfiltration, or provider control-plane issues.
- Automation roles, deployment pipelines, and delayed log delivery can create false positives; correlate caller identity, user agent, and change tickets.

## Reference data boundary note
No cloud credentials, audit exports, or resource templates are bundled; use approved provider access and local evidence.
