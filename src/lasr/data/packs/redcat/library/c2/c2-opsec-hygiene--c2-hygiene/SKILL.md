# C2 OPSEC Hygiene

**Domain:** c2 - operational security hygiene for command-and-control infrastructure.

## Purpose
Maintain separation, least exposure, clean configuration, and disciplined teardown across C2 assets. Hygiene prevents callbacks from leaking operator identity and keeps engagements from contaminating one another.

## When to use
- Before deploying any new C2 server, domain, certificate, or redirector.
- During periodic review of an active engagement infrastructure.
- After an engagement or when retiring infrastructure and accounts.

## Workflow
1. Inventory every asset: servers, domains, certificates, cloud accounts, redirectors, payloads, and credentials.
2. Confirm each engagement has isolated assets and no shared identity, domain, or certificate reuse.
3. Remove default banners, debug modes, sample files, and test agents from internet-facing services.
4. Restrict management interfaces to operator addresses or a management VPN.
5. Verify DNS records, certificate transparency exposure, and historical IP reuse assumptions.
6. Review logs for operator addresses, personal identifiers, or verbose debug output.
7. Rotate or revoke credentials and certificates on a schedule or after any suspected exposure.
8. Retire assets by revoking keys, removing DNS, deleting cloud resources, and recording teardown.

## Signals and validation
- Each engagement maps cleanly to its own asset inventory and account set.
- External scans of front ends return only intended cover responses and no default pages.
- Logs are free of personal usernames, home addresses, or unrelated engagement data.
- Retired domains and addresses no longer resolve to or serve active infrastructure.

## Pitfalls
- Reusing a domain, certificate, or cloud account across unrelated engagements.
- Editing payloads or redirectors from personal devices or signed-in browser sessions.
- Leaving stale DNS or cloud snapshots that reveal prior infrastructure.
- Writing verbose logs that capture full task output containing sensitive target data.

## Output contract
- Asset inventory grouped by engagement and owner role.
- Hygiene findings with severity, evidence, and remediation status.
- Rotation and teardown records with dates and verification results.
- Standing checklist for the next deployment.
