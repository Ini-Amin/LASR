# OAuth 2.0 and OIDC misconfiguration playbook

## Use when
An application delegates login, consent, or API access to an OAuth or OIDC
provider. Prioritize when the client is public, redirect URIs are broad, or
multiple clients share one authorization server.

## Inputs to collect
- Authorization endpoint, token endpoint, issuer, JWKS URL, client_id values.
- Registered redirect URIs, allowed grant types, response types, scopes.
- Cookie domains, SameSite values, and whether the SPA stores tokens in JS.

## Test sequence
1. Decode a real authorization request and record client_id, redirect_uri,
   response_type, scope, state, nonce, code_challenge, and code_challenge_method.
2. If state or nonce is missing, replay an authorization code response with a
   different session. Confirm account confusion or login CSRF end to end.
3. Vary redirect_uri with path traversal, extra path segments, encoded slashes,
   case changes, port changes, and subdomain lookalikes. Treat only a full
   authorization code or token delivered to your controlled URI as proof.
4. Send an existing authorization code to a different client_id, redirect_uri,
   or code_verifier. A usable token proves missing binding.
5. Drop code_challenge or send plain challenge when PKCE is advertised. A
   public client issuing tokens without verifier proves PKCE downgrade.
6. Request unregistered scopes and inspect reflected consent and token scopes.
   Extra scope in the access token is proof; UI-only text is not.
7. Check id_token validation: swap issuer, audience, alg, expiry, or signature.
   Confirm the protected resource accepts the forged token.
8. Test account linking: create two accounts with the same verified email, or
   reuse a pending link state across sessions, then check which account wins.

## Verification
- Store the complete request and response with cookies and redirects.
- Use a second session as the negative control for CSRF and linking tests.
- Quote the response field that proves the outcome: token JSON, account name,
  or the protected resource body accessed with the resulting token.

## False positives
- Redirect mismatch returned an error page but never reached the callback.
- Client rejected the code on token exchange while the UI showed success.
- Scope appeared in a decoded token only after refresh, not on initial issue.
- Provider email is not verified despite the profile showing an email field.

## Safety
- Do not loop token exchanges blindly; many providers invalidate codes after
  one failed attempt. Log every attempt and use fresh codes.
