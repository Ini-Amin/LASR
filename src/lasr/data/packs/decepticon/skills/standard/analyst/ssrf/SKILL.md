# Server-Side Request Forgery Assessment

## Purpose
Identify and validate server-side request forgery in authorized applications while proving server-side fetch behavior safely.

## Inputs
- Approved endpoints that fetch URLs, previews, webhooks, imports, or images.
- Allowlisted callback host, internal test target, and metadata simulation.
- Egress and rate constraints plus evidence storage.

## Procedure
1. Map URL-accepting features and expected destination controls; baseline a normal external fetch.
2. Use an approved callback listener to detect server-side requests; vary scheme, host, port, and redirect behavior.
3. Test parser bypasses: numeric or octal addresses, IPv6, user information fields, DNS rebinding hints, and alternate encodings.
4. Probe internal test services and cloud metadata simulation; read only bounded responses and avoid sensitive endpoints.
5. Test redirect following, protocol support such as HTTP or gopher where approved, and response reflection.
6. Clean up callback data, record raw requests and listener logs, and document allowlist and egress fixes.

## Verification signals
- Callback log shows a source address and timing distinct from browser fetches.
- Internal response or metadata value matches the controlled test fixture.

## Escalation or false positives
- Stop and notify on unexpected access to real metadata, internal admin services, or credential endpoints.
- Link previews cached server-side and analytics pixels can create false positives; verify with a unique token and request correlation.

## Reference data boundary note
No cloud metadata dumps, URL lists, or listener binaries are bundled; use approved local harnesses.
