# Operational Security Planning

## Purpose
Protect people, credentials, infrastructure, and engagement data while authorized security work is planned, executed, and closed.

## Inputs
- Written authorization, approved identities, and rules for client communication.
- Secret manager, account inventory, and approved device or network profile.
- Artifact retention schedule and sanitization checklist.

## Procedure
1. Define the engagement threat model, authorized personas, and data classification before acquiring infrastructure.
2. Separate client, personal, and test accounts; never reuse production credentials for testing.
3. Store secrets in the approved manager and reference them by name in tickets and scripts.
4. Minimize metadata in domains, certificates, documents, and source addresses; align with the approved cover story.
5. Use approved communication channels and record decisions, not sensitive secrets, in shared notes.
6. Close by rotating test credentials, revoking tokens, archiving needed logs, and sanitizing local workspaces.

## Verification signals
- Secret scans of deliverables show no live credentials or tokens.
- Account, domain, and artifact inventories reconcile with the approval record.

## Escalation or false positives
- Any credential exposed outside the approved manager requires immediate rotation and review.
- Apparent attribution to the client or a third party is a planning false positive; verify infrastructure ownership before use.

## Reference data boundary note
No bundled identity lists, provider accounts, or secret stores are included; rely on approved local sources.
