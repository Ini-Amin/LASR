# GraphQL depth and authorization playbook

## Use when
The target exposes a GraphQL endpoint, or consumes GraphQL internally while a
REST proxy exposes objects. Start with one simple query to confirm the endpoint
and auth model.

## Recon
1. Confirm the endpoint accepts queries and record the transport (GET, POST
   JSON, or batched arrays).
2. If introspection is enabled, list types, fields, mutations, and arguments.
   If disabled, recover schema hints from errors, JS bundles, and field guessing.
3. Identify node or global ID lookups, connection edges, and nested object
   resolvers. These are frequent object-level authorization gaps.

## Test sequence
1. Run the same query as anonymous, low-privilege, peer, and admin identities.
2. Swap ids in root fields and nested fields independently. A peer object
   returned inside a nested field is proof of BOLA.
3. Test mutations by running them with a peer or low-privilege identity and
   reading the object back as owner to confirm state change.
4. Probe field-level authorization: request privileged fields on an object you
   legitimately own, then check whether hidden fields are returned anyway.
5. Check aliases and fragments: duplicate a hidden field under aliases or
   embed it in fragments if direct requests are filtered.
6. Test depth and batch limits: send a bounded deep query or an array of
   queries to check cost controls and partial-error leakage. Do not run a DoS
   payload; keep depth and batch size modest and documented.
7. Inspect error messages for stack traces, SQL text, internal ids, and type
   system details.

## Verification
- Store the complete GraphQL request and JSON response.
- Quote the field path and value proving cross-object or privileged access.
- Use the owner identity read as the negative control.
- For mutation impact, confirm the change via a separate read request.

## False positives
- Resolver returns null with 200 status and errors array; status alone is weak.
- A public field is visible to every identity by design.
- Batch response mixes results from a privileged identity used in setup.
- Persisted queries ignore your modified body and replay a cached query.
