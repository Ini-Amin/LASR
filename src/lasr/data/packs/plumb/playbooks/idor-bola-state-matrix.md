# IDOR and BOLA state matrix playbook

## Use when
Endpoints accept object identifiers, usernames, document keys, or path
segments, or an authorized user can view a list of objects. Build access
matrices, not one-off guesses.

## Build the matrix
For each endpoint define rows (identities) and columns (operations):

| Identity | Read own | Read peer | Update peer | Delete peer | List others | Transfer |
|---|---|---|---|---|---|---|
| anonymous | baseline | baseline | baseline | baseline | baseline | baseline |
| user_a | allowed | target | target | target | target | target |
| user_b | allowed | target | target | target | target | target |
| admin | allowed | allowed | allowed | allowed | allowed | allowed |

Use operator identities with separate sessions. If the app uses cookies,
run login setup steps for each identity first and confirm session ownership
with a /me style endpoint.

## Probe order
1. Confirm your own object id and response shape.
2. Switch only one identifier at a time: numeric increment, decrement, UUID
   from a second account, prefixed IDs, slug values, and encoded variants.
3. Repeat with method changes only where documented (GET, HEAD, PUT, PATCH,
   DELETE) and compare status plus body hash.
4. For nested objects, change parent and child independently to see which one
   is authorization-checked.
5. Check bulk and export endpoints, search filters, and GraphQL node lookups.
6. Record whether a denial is 401, 403, or 404 and whether the body leaks data.

## Verification
- A status difference alone is weak when error pages differ by identity.
- Proof requires peer data in the response or a state change visible when the
  owner reads the object again.
- Store baseline and probe responses plus the identity used for each request.

## False positives
- Public objects intentionally readable by every authenticated user.
- Peer id returned from a list endpoint that is scoped to the caller.
- Admin session reused accidentally for the peer request.
- Cache served the caller's response for the peer URL.

## Stateful checks
- After logging in as identity A, reuse the cookie for permission checks that
  are not bound to the session.
- Test IDs that were deleted or never created to distinguish existence leaks
  from authorization leaks.
