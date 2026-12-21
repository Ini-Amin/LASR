# Authorization differential testing playbook

## Use when
The target has roles, plans, tenants, teams, or feature gates and you can
obtain two or more authorized identities. The goal is to prove a missing or
misordered authorization check with a replayable request pair.

## Prepare identities
- Use one low-privilege identity, one peer identity, and one privileged
  identity when available.
- For each identity, verify who you are with a profile endpoint and record the
  role or plan the server reports.
- Run login or token setup separately per identity so cookies do not leak.

## Differential sequence
1. Baseline the target endpoint anonymously to capture the unauthenticated
   shape (401, redirect, or cached page).
2. Request the same endpoint as each identity with identical headers and body.
3. Compare status, content type, body hash, and a stable field from the body.
4. If low privilege sees the privileged payload, repeat once with a fresh
   session to rule out session mix-up.
5. For stateful endpoints, register login setup steps, then test the main
   request. Include an anonymous baseline when the endpoint is expected to
   deny anonymous users.
6. Exercise path normalization: trailing slash, double slash, case, encoded
   dot segments, and alternate verbs.
7. Check direct object and action endpoints: users, teams, billing, exports,
   invites, settings, admin actions, and API keys.

## Verdicts
- unauthorized_access: an identity in denied_identities gets a 2xx payload
  that belongs to another owner or privileged scope.
- missing_access: an allowed identity is denied, which may indicate a broken
  session setup or an unexpected gate.
- access_control_ok: denied identities receive 401 or 403 and allowed
  identities succeed as expected.
- inconclusive: identities see identical generic pages or setup failed.

## Evidence
- Keep the full request and response per identity with status and evidence
  hash. Quote the field that proves the authorization failure.
- Use the privileged identity response as negative control when matching data.

## False positives
- Login setup failed silently and all identities are actually anonymous.
- The endpoint is public and the payload contains no private fields.
- A generic 200 shell page differs only by HTML nonce.
