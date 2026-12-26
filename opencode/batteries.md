# Test batteries

Per-class checklists the hunter enumerates before probing a class. Each
battery ends the same way: observed impact plus a benign negative
control, recorded as evidence, or it is a note, not a finding.

## XSS (lane: `lasr xss`)

- Reflected, DOM fragment-route, POST form, stored form/API/GraphQL,
  blind with operator callback, postMessage, header/cookie reflection.
- Context first (html, attribute, script, style), then payload ladder,
  then bypass variants only after a proven reflection.
- Confirm by canary execution in a real browser, never by reflection.

## Access control / IDOR

- Two accounts minimum. Swap object ids, roles, and tenants in both
  directions. Check list, detail, export, and delete paths separately.
- Negative control: the same request with the owner's session must work,
  the stranger's must not. Both halves are evidence.

## Authentication and session

- Login, logout, password reset, MFA enrollment and recovery, session
  fixation, token expiry and revocation, concurrent sessions.
- Check what survives a password change: old tokens, API keys, remember
  cookies.

## SSRF and outbound fetch

- URL parameters, webhooks, import-from-URL, PDF/image renderers.
- Prove with an operator-controlled callback carrying only a nonce.
  Never exfiltrate internal responses beyond the minimum proof.

## Injection (SQL, NoSQL, command, template)

- Error, boolean, and time differentials against a benign baseline.
- Extract nothing beyond proof of control; no data dumps as evidence.

## File upload and stored content

- Type, extension, content-type, and filename differentials; SVG and
  HTML rendering in a viewer context; path traversal in stored names.
- Clean up every plant you create and verify it is gone.

## Business logic

- Price, quantity, coupon, quota, and race conditions on state changes.
- State the rule the program itself promises, then show it broken with
  the smallest transaction that proves it.

## API and GraphQL

- Introspection state, field-level authorization, batching, aliasing,
  subscription and file-upload mutations.
- Sensitive mutations (payment, admin, password) are never planted.
