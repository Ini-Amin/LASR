# CORS, CSRF, and cross-site chain playbook

## Use when
The target uses cookie sessions or CORS responses and exposes state-changing
actions or sensitive read endpoints. The goal is a concrete browser-level
read or write impact, not a header curiosity.

## CORS read test
1. Send a request with Origin set to a controlled attacker origin and observe
   Access-Control-Allow-Origin and Access-Control-Allow-Credentials.
2. Repeat with null origin, a sibling subdomain, a lookalike suffix, and a
   domain that exercises regex mistakes (prefix-only or unescaped dot).
3. If credentials are reflected, perform the cross-origin read in a real
   browser context with cookies include. Confirm that JavaScript can read
   sensitive JSON, not just that headers exist.
4. Check preflight behavior for custom headers and non-simple methods, and
   whether preflight is cached or skipped.
5. Test postMessage listeners for missing origin checks only when a real
   sender and receiver pair exists.

## CSRF write test
1. Identify state-changing endpoints and whether they rely on cookies alone.
2. Check token binding: does the token belong to the session, can it be
   reused, and is it validated on every method?
3. Try modern bypass shapes: sibling subdomain cookie scope, GET mutations,
   JSON via text/plain, method override headers, Origin omitted, and token
   path normalization. Use only documented or evidenced behavior.
4. For SameSite=Lax, determine whether a top-level GET navigation reaches a
   state-changing endpoint or whether a popup flow bridges it.
5. Confirm the state change from a separate identity or a fresh read after the
   forged request.

## Verification
- For CORS, capture the exact browser read result and cookie-scoped response.
- For CSRF, show the forged request and post-state as the victim user.
- Include same-origin baseline and an origin that should be denied.

## False positives
- ACAO is reflected but credentials are not allowed, so JS cannot read cookies.
- Browser blocked the request due to mixed content or CSP connect-src.
- Endpoint accepts POST but ignores the cookie for anonymous defaults.
- State change was already applied before your forged request.
