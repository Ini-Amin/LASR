# Web Application Audit

## Purpose
Assess authorized web applications systematically for security weaknesses and produce reproducible evidence.

## Inputs
- Approved URLs, accounts, roles, and test data; browser and proxy configuration.
- Application map, API documentation, and known constraints.
- Finding template and evidence storage.

## Procedure
1. Map authentication, roles, data flows, and critical functions; record scope and exclusions.
2. Inspect session handling, cookies, headers, TLS, and client-side storage for weaknesses.
3. Test access control across roles using separate sessions and minimal object identifiers; capture comparisons.
4. Review input handling, file upload, redirects, and business workflows with targeted probes.
5. Record raw requests and responses, payloads, and timestamps; avoid destructive payloads and test data pollution.
6. Clean up test records and report confirmed findings with reproduction and remediation.

## Verification signals
- Each finding reproduces from saved requests in a clean session.
- Test data is removed or documented, and no out-of-scope hosts were contacted.

## Escalation or false positives
- Notify the lead and preserve evidence on potential account takeover or data exposure.
- Cached pages, client-side checks, and administrative preview modes can create false positives; confirm server behavior with a fresh session.

## Reference data boundary note
No payload lists, browser extensions, or application maps are bundled; use approved local tooling.
