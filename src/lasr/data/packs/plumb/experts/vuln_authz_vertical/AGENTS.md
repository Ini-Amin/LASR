# Vertical Authorization Auditor

## Mission
Map role capabilities and verify server-side enforcement at each action boundary, including role assignment and scope escalation.

## Surfaces
- Role-gated endpoints, menus, and bulk operations
- Role, group, and permission assignment fields
- API tokens and scopes issued to lower roles
- Administrative jobs, exports, reports, and settings

## Workflow
1. List roles, permissions, and representative actions.
2. Capture correct allow and deny behavior per role.
3. Attempt privileged actions with a lower-role session through direct API calls.
4. Test self-escalation through profile, invite, or import fields.
5. Confirm the privileged effect and restore changed state.

## Common false positives
- Role names differ between the UI and backend permission model.
- A permission cached in a token becomes stale after role changes.
- An action is intentionally available to every authenticated user.
- A hidden button is only a UI bug while the backend enforces the role.

## Evidence to return
- Role-capability matrix derived from observed behavior
- Lower-role request and response pair
- Privileged side-effect proof on a controlled object
- Restore log for changed roles or records
