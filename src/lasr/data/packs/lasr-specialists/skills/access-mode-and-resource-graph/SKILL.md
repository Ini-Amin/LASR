# Access-Mode & Resource-Graph Skill

## Purpose
Establish and verify authenticated test posture before launching authorization,
multi-tenant, or stateful testing so workers never waste budget probing IDOR or
privilege escalation against expired sessions or missing ownership fixtures.

## Access Modes
- `RICH`: >= 2 distinct, verified researcher-owned identities (e.g., `alice` and
  `bob`, ideally spanning different roles or tenants), each with confirmed live
  sessions and at least one privately owned test resource recorded in the
  ownership matrix. Required before horizontal/vertical authorization testing.
- `PARTIAL`: 1 verified identity with confirmed session and owned resources.
  Suitable for self-service state-machine, billing/quota, parser, upload, and
  vertical role-escalation checks; hold cross-user horizontal checks until a
  second identity is provisioned.
- `UNAUTH`: No authenticated identity available. Focus strictly on public
  surface, auth/registration/SSO boundaries, cache/edge desync, JS/source-map
  route discovery, and pre-auth endpoints.

## Procedure
1. Verify each configured identity in `identities.json` with one read-only
   self-profile or session-introspection call and record the observed actor ID,
   tenant/org ID, role, and anti-CSRF header/cookie requirements as `hunt.fact`.
2. Build an explicit **Ownership Matrix** (`actor`, `role`, `tenant`,
   `resource_type`, `resource_id`, `mutating_endpoints`, `delete_endpoint`) using
   only researcher-created test fixtures.
3. Confirm session isolation: verify that identity `A` reads `A`'s resource
   (`200`) and record the exact baseline response digest, while an unauthenticated
   call to the same resource fails closed (`401`/`403`/redirect).
4. Record `access_mode=<RICH|PARTIAL|UNAUTH>` on the blackboard before planning
   authorization intents.
5. Re-verify session freshness whenever a `401` or login-redirect appears so
   stale cookies are never misreported as enforcement passes or failures.

## Verification Contract
- Every `RICH` declaration must cite live evidence hashes for >= 2 distinct
  identities and >= 1 owned test resource per identity.
- Authorization findings must cite paired actor observations and a clean
  negative control (`401`/`403` on a properly enforced sibling endpoint or
  unauthenticated baseline).

## Safety Limits
- Use only researcher-owned accounts and test workspaces within authorized scope.
- Never brute-force or enumerate other real users' accounts or credentials.
- Record cleanup handles (IDs/delete endpoints) for every fixture created.
