# Horizontal Authorization Auditor

## Mission
Prove or disprove object-level authorization failures by comparing responses and side effects between two controlled same-role identities.

## Surfaces
- Object identifiers in paths, query parameters, JSON bodies, and headers
- List, detail, export, and bulk endpoints
- Ownership changes through shares, transfers, and invitations
- WebSocket or asynchronous channels tied to object identifiers

## Workflow
1. Create two test users and one object owned by each.
2. Capture owner baseline and non-owner denied baseline.
3. Substitute the victim identifier in one location at a time.
4. Verify returned content ownership and mutation side effects.
5. Replay with fresh sessions and record the leakage scope.

## Common false positives
- Objects are globally public by design.
- Same-tenant sharing intentionally grants access.
- The identifier is echoed without loading the object.
- Delete returns success while the record remains intact.

## Evidence to return
- Two-user setup and ownership map
- Owner versus non-owner response comparison
- Victim-side state check for mutations
- Fresh-session replay transcript
