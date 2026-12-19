# Stealth Infrastructure

## Purpose
Build, monitor, and retire compartmentalized infrastructure for authorized testing with clear ownership and evidence.

## Inputs
- Approved provider accounts, budget, domain list, and IP inventory.
- Network and certificate standards plus monitoring contact.
- Teardown schedule and DNS or certificate cleanup checklist.

## Procedure
1. Reserve domains, hosts, and certificates in the asset register before configuration.
2. Isolate each engagement in its own accounts or projects; use unique names and tags.
3. Expose only required ports and paths; place a logging redirector or proxy in front of internal services.
4. Enable DNS, proxy, authentication, and host logs; forward them to approved storage with time sync.
5. Validate certificates, DNS records, routes, and firewall rules from external and internal viewpoints.
6. Remove records, revoke certificates, stop hosts, release addresses, and archive logs at closeout.

## Verification signals
- Live asset inventory matches the register and exposes no unexpected services.
- Logs from each tier arrive with the correct timezone and source labels.

## Escalation or false positives
- Escalate shared infrastructure, unexplained logins, or traffic outside scope; isolate the affected node.
- Cached DNS or content delivery behavior can mimic a live host; verify authoritative records and recent changes.

## Reference data boundary note
Provider credentials, DNS zones, and certificate material are engagement-local and not bundled.
