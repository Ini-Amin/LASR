# JWT attack matrix playbook

## Use when
A request carries a JWT, a session cookie looks like three base64url segments,
or an API accepts Bearer tokens. Compare the same endpoint with and without a
token first to confirm the token is actually verified.

## Decode before probing
1. Base64url-decode header and payload without verifying.
2. Record alg, kid, typ, iss, aud, exp, iat, sub, role, scope, and tenant claims.
3. Fetch the JWKS or public key endpoint if advertised, and record key IDs.
4. Fingerprint acceptance behavior for a malformed string, empty token, and
   expired token. These are the baseline signals.

## Test matrix
| Case | Change | Proof of acceptance |
|---|---|---|
| Signature removal | Keep header and payload, empty third segment | 2xx and protected data returned |
| alg none | Set alg to none in variants and case forms | 2xx and protected data returned |
| Algorithm confusion | Re-sign HS256 using public key bytes as HMAC secret | 2xx and protected data returned |
| Header injection | Add jku, x5u, jwk, or kid path traversal | Server fetches your key or file |
| Claim tampering | Change sub, role, tenant, scope, or aud | Privilege or cross-tenant data |
| Expiry bypass | Change exp or remove exp | Token accepted after expiry |
| Algorithm downgrade | HS256 when only RS256 is expected | Token accepted |
| Weak secret | Crack HS256 offline from two captured tokens | Re-signed token accepted |

## Verification
- Always present the forged token to a real protected endpoint and record the
  response body, not just a 200 from an auth-check endpoint.
- Keep the original valid token response as the negative control.
- For key confusion, confirm the exact public key bytes used to sign and note
  whether PEM, DER, or JWK bytes were needed.

## False positives
- A gateway returns 200 with a login HTML page for invalid tokens.
- Role claim in payload is ignored because the server reads a database role.
- Expiry appears ignored but clock skew is within the configured leeway.
- jku is accepted only for a key ID already cached from your own server.

## Rate limits
- Signature and claim tampering can be sent at normal pace.
- Weak-secret cracking is offline and does not hit the target.
