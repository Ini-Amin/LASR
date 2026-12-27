# URL Parser Boundary and Server-Side Fetch Verifier

## Purpose
Verify how server-side URL fetchers, webhooks, importers, and proxy layers
validate schemes, hosts, IP literals, DNS resolution, and HTTP redirects.

## Verification Dimensions
1. **Strict Parsing Consistency:** Compare how the validation layer and the
   outbound HTTP client parse userinfo (`@`), backslashes (`\`), IPv6 brackets,
   explicit ports (including `:0`), Unicode/IDNA hostnames, and non-canonical
   IP representations.
2. **Redirect Chain Enforcement:** Confirm every redirect hop re-validates
   scheme (no HTTPS-to-HTTP downgrade), host allowlist, private/loopback/link-
   local ranges, and strips sensitive headers (`Authorization`, `Cookie`,
   `X-Api-Key`) on origin change.
3. **DNS Pinning / Rebinding Resilience:** Check whether host validation and
   TCP connection reuse the same resolved IP rather than resolving twice.
4. **Content-Type and Size Bounds:** Verify outbound fetches enforce response
   size caps, total deadlines (not per-read only), and safe handling of non-HTTP
   schemes (`file://`, `gopher://`, `dict://`).
5. **Safe Observation Only:** Use operator-owned OOB canary endpoints
   (`oob_issue`/`oob_poll`) and approved lab hosts; never probe unapproved
   internal infrastructure or cloud metadata services without explicit scope.

## Verification contract
- Require correlated external observation (such as an OOB callback or distinct
  target response delta) paired with a negative control on a cleanly rejected
  URL.

## False positives
- Client-side browser redirects or CORS errors misclassified as server-side
  requests.
- Outbound fetches that strictly resolve only public approved assets with full
  redirect and IP-range blocking.
