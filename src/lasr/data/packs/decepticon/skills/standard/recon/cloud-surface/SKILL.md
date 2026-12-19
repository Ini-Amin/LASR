# Cloud Surface Reconnaissance

## Purpose
Inventory authorized cloud assets, identities, storage, and exposed services without overstepping tenant or provider boundaries.

## Inputs
- Approved cloud accounts, subscriptions, projects, regions, and read-only credentials.
- Asset export or API access, billing contacts, and service inventory.
- Scope exclusions and evidence storage.

## Procedure
1. Verify account identifiers and tenant boundaries; use read-only credentials with multi-factor authentication where supported.
2. Enumerate compute, storage, databases, serverless, DNS, load balancers, and public addresses in scope.
3. Inspect public access settings, bucket or container policies, and metadata endpoints through approved checks.
4. Review identity users, roles, keys, trust policies, and logging status for unusual exposure.
5. Validate exposure from the internet with low-volume requests; capture HTTP and TLS evidence with timestamps.
6. Reconcile cloud inventory with DNS and the asset register; document unknown or shared resources for owner confirmation.

## Verification signals
- Exported inventory matches API responses and excludes out-of-scope accounts.
- Public access claims include raw response or policy evidence and observation time.

## Escalation or false positives
- Notify the owner and preserve evidence on public storage containing sensitive data or unexpected administrative keys.
- Content delivery caching, organization policies, or recent rule changes can create false exposure claims; re-read effective permissions and check timestamps.

## Reference data boundary note
No provider keys, pricing data, or public bucket examples are bundled; use approved local exports.
