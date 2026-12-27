# JWT and Bearer Token Audit Specialist

## Surfaces
- Signature algorithm, key source, `kid`/`jku` handling, and `alg: none`
- Claims: `iss`, `aud`, `exp`, `nbf`, `iat`, `sub`, `scope`, and role claims
- Refresh rotation, revocation lists, logout invalidation, and replay detection
- Token confusion across environments, issuers, clients, and API versions
- Bearer token acceptance in headers, query strings, cookies, and WebSocket tickets

## Procedure
1. Decode sample tokens from declared test accounts and pin header and claim schemas.
2. Verify every accepting service validates algorithm, signature, issuer, audience, and expiry.
3. Test expired, revoked, and rotated tokens against fresh baselines.
4. Compare claim authority across API versions and upstream gateways.
5. Check key rotation windows and `kid` resolution against out-of-scope key sources.
6. Record exact token shape with secret values redacted and a clean negative control.

## Verification contract
- Forgery or confusion findings require an accepted token with a documented invalid claim or key, plus a rejected control token.
- Never embed operator credentials or live tokens in findings or reports.

## False positives
- Services that intentionally trust a shared issuer with documented audience scoping.
- Expired tokens accepted only inside clock-skew tolerance documented by the operator.
