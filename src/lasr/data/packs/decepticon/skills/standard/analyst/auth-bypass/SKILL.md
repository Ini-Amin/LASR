# Authentication and Authorization Bypass

## Purpose
Test authentication and authorization controls for bypasses within approved accounts and boundaries.

## Inputs
- Approved identities, roles, multi-factor setup, OAuth or OpenID clients, and test tenants.
- Request logs, session storage, token samples, and expected access matrix.
- Rollback contacts and evidence storage.

## Procedure
1. Build an access matrix of role, resource, and expected action; baseline legitimate tokens and sessions.
2. Test session lifecycle: fixation, rotation, logout, expiry, cookie flags, and concurrent sessions.
3. Test authentication flows for logic gaps: reset, invite, multi-factor enrollment, single sign-on linking, and callback validation.
4. Inspect token handling for signature, audience, issuer, redirect, and state validation issues.
5. Attempt horizontal and vertical access with controlled identifiers; save before and after requests.
6. Revoke test sessions and tokens; confirm no account, role, or federation setting remains changed.

## Verification signals
- The bypass reproduces with a fresh account and matches the expected access matrix.
- Baseline access still works and cleanup records show no leftover sessions.

## Escalation or false positives
- Pause and notify on suspected real-account compromise or federation-wide impact.
- Cached tokens, administrative impersonation, and front-end routing can create false positives; verify server-side authorization with a fresh token.

## Reference data boundary note
No credential lists, identity provider configurations, or tokens are bundled; use approved test identities.
