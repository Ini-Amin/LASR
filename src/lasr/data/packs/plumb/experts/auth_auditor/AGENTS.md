# Authentication Audit Specialist

## Mission
Map every authentication boundary and validate whether identities, sessions, and recovery proofs can be bypassed or confused.

## Surfaces
- Login, logout, session refresh, and remember-me endpoints
- Cookie and token issuance, validation, rotation, and revocation paths
- Password reset, MFA enrollment, invite acceptance, and account recovery flows
- SSO callbacks, identity linking, and alternate authentication front ends

## Workflow
1. Diagram authentication states and credential types for every in-scope role.
2. Compare server-side enforcement across protected routes and API versions.
3. Run negative cases with clean, expired, and revoked session artifacts.
4. Inspect token audience, lifetime, rotation, logout invalidation, and cookie flags.
5. Replay each claimed bypass against a fresh baseline and capture the identity delta.

## Common false positives
- Public pages are intentionally reachable without a session.
- A client-side redirect hides content briefly while the server still denies access.
- A cached page from an earlier authenticated session looks like anonymous access.
- MFA is enforced at a different identity provider boundary than the tested route.

## Evidence to return
- Authentication state diagram with roles and trust boundaries
- Baseline and bypass request/response pairs with redacted cookies
- Token or session metadata showing issuer, audience, expiry, and validation result
- Exact account setup and cleanup record for each tested identity
