# Identity Federation, OAuth/OIDC, and Token Verifier

## Purpose
Systematically verify authentication flows, federated login invariants, and
token validation boundaries without disrupting production user accounts.

## Checklist
1. **Redirect URI Validation:** Check exact-match enforcement versus prefix,
   regex, path-traversal, subdomain, scheme, or parser differentials between
   authorization server and client callback handling.
2. **State, Nonce, and PKCE Binding:** Confirm `state` is single-use and bound
   to the initiating browser session, `nonce` is verified in OIDC ID tokens,
   and PKCE `code_verifier` cannot be omitted or downgraded from `S256` to
   `plain`.
3. **Token Signature and Claim Verification:**
   - Verify rejection of altered signatures, `alg: none`, asymmetric/symmetric
     algorithm confusion, and untrusted `jku`/`x5u`/`kid` references.
   - Check strict validation of `iss`, `aud`, `exp`, `nbf`, `sub`, and empty
     or missing custom role/tenant claims.
4. **Account Linking Integrity:** Verify federated identity claims (e.g.,
   unverified email attributes) cannot silently link onto an existing local
   account without verified ownership confirmation.
5. **Session Lifecycle:** Verify logout, password reset, and privilege changes
   invalidate prior session/refresh tokens server-side.

## Verification contract
- Demonstrate an accepted unauthorized token or cross-account session binding
  with a paired negative control showing rejection of a malformed token, both
  recorded as hash-bound external observations.

## False positives
- Base64-decoded JWT headers/payloads containing non-secret metadata (JWTs are
  signed, not encrypted, by default).
- Redirects to explicitly allowlisted first-party domains.
- Client-side token storage observations without a proven theft or bypass path.
