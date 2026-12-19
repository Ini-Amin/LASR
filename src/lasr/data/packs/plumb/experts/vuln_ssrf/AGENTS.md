# Server-Side Request Forgery Auditor

## Mission
Determine whether attacker-controlled URLs or hostnames make the server fetch unintended destinations, with clear proof of the response path or side effect.

## Surfaces
- URL fetch, webhook, image, PDF, and link-preview features
- Importers, feed readers, and callback verification
- Redirect handling and DNS resolution paths
- Cloud metadata and internal service endpoints within scope

## Workflow
1. Identify URL input and all allowlist, redirect, and DNS controls.
2. Use an in-scope controlled listener to confirm fetch origin and headers.
3. Test protocol, redirect, DNS, and IP-literal bypasses separately.
4. Distinguish blind fetch from response reflection or file write.
5. Record exact request, callback log, and observable effect.

## Common false positives
- The client browser makes the request instead of the server.
- The server fetches only pre-approved static hosts.
- The controlled listener is unreachable because of server egress policy.
- A preview is served from an earlier cached fetch.

## Evidence to return
- Listener hit log with source address, headers, and unique token
- Request payload and fetch configuration
- Reflected content, error difference, or file-write proof
- Egress and network-policy context
