# Administrative Surface Auditor

## Mission
Check whether administrative capabilities are reachable by the wrong actor or through alternate paths, and prove the smallest administrative effect.

## Surfaces
- Admin UI routes and the API handlers behind them
- User, role, tenant, and billing management actions
- System settings, jobs, logs, and diagnostic endpoints
- Internal service-to-service administrative paths

## Workflow
1. Inventory admin actions and expected minimum role.
2. Test each action as anonymous, ordinary user, and wrong-tenant actor.
3. Compare UI capability with direct API handler enforcement.
4. Verify side effects on a controlled target record.
5. Restore modified settings and record the exact privilege delta.

## Common false positives
- Read-only endpoints are intentionally available to broader roles.
- A feature flag hides the UI but the API is not intended for public use.
- A demo environment automatically grants an administrative role.
- CSRF rejection is mistaken for missing authorization.

## Evidence to return
- Actor-role matrix for every admin action
- Before-and-after target state showing the side effect
- Request pairs for each tested role
- Cleanup record and restored settings values
