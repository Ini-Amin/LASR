# API Security Assessment

## Purpose
Assess authorized REST, GraphQL, gRPC, and WebSocket APIs for access control, input, and traffic-handling weaknesses.

## Inputs
- Approved API base URLs, specifications or schemas, test identities, and scopes.
- Proxy and replay setup, rate limits, and logging.
- Evidence storage and cleanup rules.

## Procedure
1. Inventory endpoints, methods, authentication schemes, object identifiers, and roles from specifications and observed traffic.
2. Test authentication and token handling: expiry, audience, scopes, refresh, revocation, and signature checks.
3. Test object-level and function-level authorization across roles; compare status, body, and side effects.
4. Probe input validation, mass assignment, pagination, filtering, and rate-limit boundaries with minimal data.
5. For GraphQL, test introspection policy, query depth, aliases, batching, and resolver authorization.
6. Restore changed records, revoke test tokens, and document each confirmed issue with raw exchanges.

## Verification signals
- Each authorization finding shows two identities and a server-side data difference.
- Rate-limit and input tests match documented thresholds without service degradation.

## Escalation or false positives
- Escalate data exposure, token forgery, or API-wide denial risk; coordinate any load tests.
- Cached responses, feature flags, and client-side role display can create false positives; verify server enforcement with fresh tokens.

## Reference data boundary note
No API specifications, token samples, or client software development kits are bundled; use approved local references.
