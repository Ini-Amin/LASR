# Multi-Tenant SaaS Isolation Verifier

## Target Surface
B2B multi-tenant SaaS platforms with organizations, workspaces, projects, teams,
custom subdomains, SSO/SCIM provisioning, webhooks, async exports, and bulk APIs.

## Inputs
- `access_mode=RICH` with two distinct test organizations (`orgA` owned by
  `alice`, `orgB` owned by `bob`) plus at least one lower-privilege member role
  inside `orgA`.

## Test Order
1. **Tenant Context Mismatch:**
   - Compare how tenant context is resolved across URL path (`/orgs/{orgId}`),
     subdomain (`orgA.app.test`), custom headers (`X-Tenant-Id`, `X-Org-Id`),
     JWT claims, and JSON body fields (`organizationId`).
   - Supply `orgB`'s identifier in one carrier while authenticating as `orgA` to
     detect inconsistent tenant binding between gateway and service layers.
2. **Async Jobs, Exports & Webhooks:**
   - Trigger CSV/PDF/JSON exports, report generators, or webhook test deliveries
     and test whether `job_id`/`export_id`/`download_url` can be polled or
     fetched across tenants without org ownership checks.
   - Check whether webhook templates or custom fields resolve objects from
     another tenant ID.
3. **Bulk, Batch & GraphQL Nested Pivots:**
   - Test batch endpoints (`/bulk`, `/batch`, GraphQL array arguments/aliases)
     mixing one authorized `orgA` ID and one unauthorized `orgB` ID to find
     partial authorization checks that validate only the first item.
   - Traverse nested GraphQL/REST relations (e.g., `orgA` comment referencing
     `orgB` attachment/user/audit-log node).
4. **Invitations, Domain Verification & Role Demotion:**
   - Verify whether pending invite links survive revocation/role change, whether
     unverified email domains can auto-join a tenant via SSO/JIT provisioning,
     and whether demoted members retain active API keys or WebSocket channels.

## Verification Proof
- Paired cross-tenant receipt showing `orgA` reads or mutates an `orgB`-owned
  researcher fixture (citing exact unique marker), plus a negative control where
  a properly isolated sibling endpoint returns `403`/`404`.

## False Positives to Eliminate
- Public org display names/slugs intentionally shown on public login/status pages.
- Errors returning `400`/`404` without state change or private data disclosure.

## Safety Limits
- Only target your own researcher-created test organizations (`orgA`/`orgB`).
- Never probe third-party customer org IDs or domains.
