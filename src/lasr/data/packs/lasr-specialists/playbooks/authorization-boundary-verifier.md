# Object-Level Authorization and Multi-Tenant Verifier

## Purpose
Verify object-level (IDOR/BOLA), function-level (BFLA), and tenant-isolation
controls using paired operator-configured identities and deterministic diffs.

## Methodology
1. **Enumerate Object References:** Identify resource identifiers across path
   segments, query parameters, JSON bodies, GraphQL arguments, nested fields,
   and tenant-scoping headers (`X-Tenant-Id`, `X-Org-Id`, host/subdomain).
2. **Paired Identity Setup:** Use operator-configured `identities` (e.g.,
   `alice` and `bob`, plus `anonymous`) via `identity_diff` and `auth_diff`.
   Never invent or exfiltrate real user credentials.
3. **Cross-Identity Differential:**
   - Capture `alice` accessing `alice`'s resource (expected allow baseline).
   - Capture `bob` accessing `alice`'s resource (candidate test).
   - Capture `bob` accessing a nonexistent/invalid ID (negative control to
     separate generic 200 wrappers or cached responses from actual leakage).
4. **Check All Verbs and Channels:** Compare `GET`, `POST`, `PUT`, `PATCH`,
   `DELETE`, bulk/batch endpoints, export/download endpoints, and GraphQL
   nested object resolvers where top-level auth checks may not propagate.
5. **Tenant Header Consistency:** Verify whether overriding an organization or
   tenant header while keeping `bob`'s session token changes data visibility.

## Verification contract
- Require distinct evidence blobs for owner baseline, cross-identity access,
  and negative control; prove that owner-specific non-public fields appear
  verbatim in the cross-identity response.

## False positives
- Publicly readable catalog/profile fields returned identically to `anonymous`.
- Generic `200 OK` responses containing empty arrays or error envelopes.
- Shared team/workspace resources where both identities legitimately belong to
  the same tenant.
