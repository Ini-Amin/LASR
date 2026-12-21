# Open redirect and token theft chain playbook

## Use when
The app has login, logout, password reset, invite, email verification, or
OAuth callback redirects. Open redirect impact rises sharply when a redirect
can carry a token, authorization code, or password reset flow.

## Find redirect parameters
1. Map every parameter with return, next, redirect, continue, callback, url,
   target, and back names in links, forms, and error pages.
2. Test external destinations with distinct domains and confirm the final
   response is a Location header or client-side redirect.
3. Try allowed-domain bypass shapes: userinfo tricks, suffix domains, encoded
   slashes, path traversal inside the path, protocol-relative forms, newline
   and whitespace, and backslash variants if the server normalizes them.
4. Test both open redirect (off-domain) and token forwarding (whether the app
   appends session, code, token, or reset fields to the Location).

## Chain to account impact
1. OAuth/OIDC: make the redirect deliver an authorization code or token to a
   controlled listener. Only a code that yields a usable session proves impact.
2. Password reset: ask for a reset with a redirect to a controlled domain and
   confirm the reset token lands there; use it to set a password for a test
   account and log in.
3. Invite or email verification: send the flow to a controlled domain and
   confirm the token is valid and bound to a test account.
4. Login flow: check whether a successful login redirects with a session or
   token appended instead of setting a cookie only on the target origin.

## Verification
- Store the initial request, the redirect response, and the callback hit with
  the exact token or code and timestamp.
- Use a fresh test account and a clean browser context to confirm the stolen
  token works.
- Show the same token fails when bound to another client or host.

## False positives
- Redirect only fires after the user clicks a client-rendered link that lacks
  the token.
- App redirects to a fixed allowlist page that ignores the query string.
- Token in URL is already expired or single use before delivery.
- Control domain receives only a favicon request unrelated to the flow.
