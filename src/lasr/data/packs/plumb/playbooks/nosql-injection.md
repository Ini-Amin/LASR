# NoSQL injection playbook

## Use when
The backend uses document databases, key-value stores, or JSON query APIs, or
endpoints accept operator-like syntax in query strings and JSON bodies. Do not
assume SQL syntax applies.

## Detection signals
1. Baseline login, lookup, or filter requests and record response shape.
2. Send JSON objects where strings are expected, starting with equality and
   inequality operators. Compare status, body, and set size.
3. Send bracketed query parameter forms that some parsers expand into objects.
4. Probe regex and wildcard operators in search fields where the value is used
   as a filter or pattern.
5. Try boolean blind signals with a condition that is always true versus always
   false and confirm consistent differences across repeats.

## Common vectors
- Authentication bypass: operator object in username or password field that
  matches an existing account. Prove by receiving a session, not just a 200.
- Data extraction: regex or wildcard match on a known field to infer or reveal
  another document, filtered by object id or tenant.
- Server-side JavaScript: only where a where operator is accepted and the goal
  requires it; keep expressions bounded and read-only.
- Sort or projection injection: operator object in sort, fields, or filter
  parameters that alters returned objects or leaks hidden properties.

## Verification
- For auth bypass, store the login response and follow-up request to a
  protected endpoint with the resulting cookie or token.
- For extraction, quote the document field proving another owner or secret.
- Keep a benign request and a wrong-type request as controls.

## False positives
- Server returns 200 with an empty document list both times.
- Type coercion converts the object to a harmless string.
- WAF blocks every operator payload with a custom error page.
- Query matches only public documents that are normally readable.

## Safety
- Use read-only operators and small limits. Avoid expensive regex patterns,
  full collection scans, and unbounded server-side JavaScript.
