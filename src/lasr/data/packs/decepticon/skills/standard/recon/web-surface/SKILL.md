# Web Surface Reconnaissance

## Purpose
Discover and inventory authorized web-facing assets, technologies, and entry points while controlling request volume and preserving evidence.

## Inputs
- Approved domains, IP ranges, exclusions, rate limit, and time window.
- Approved resolver, proxy, and user-agent settings.
- Asset register and evidence storage.

## Procedure
1. Confirm scope and wildcard boundaries; resolve approved DNS names and deduplicate IP addresses.
2. Collect passive sources approved for use; store source, timestamp, and confidence for each asset.
3. Probe live hosts slowly; record status, TLS certificate, redirects, server headers, and resolved address.
4. Crawl only permitted paths; capture robots, sitemap, login, API, and JavaScript references.
5. Fingerprint frameworks and versions with minimal requests; record evidence and avoid intrusive checks.
6. Reconcile results into an asset inventory; mark unverified, out-of-scope, and stale entries.

## Verification signals
- Inventory entries trace to raw responses or approved passive source records.
- Request rate stays within the approved limit and logs note any throttling or blocks.

## Escalation or false positives
- Escalate unexpected production hosts, authentication walls, or web application firewall blocks.
- Wildcard DNS, shared content delivery addresses, and stale certificates can create false attribution; verify content and certificate subject names.

## Reference data boundary note
No wordlists, DNS datasets, or crawler profiles are bundled; use approved local references.
