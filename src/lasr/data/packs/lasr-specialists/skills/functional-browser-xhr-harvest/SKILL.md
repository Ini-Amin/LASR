# Functional Browser Walk & XHR Harvest Skill

## Purpose
Map high-value authenticated and single-page-application (SPA) attack surfaces
that wordlist brute-forcing misses by driving real user journeys in the browser
and harvesting XHR/fetch/GraphQL/WebSocket/Server-Action traffic into the
frontier.

## Procedure
1. Enumerate core product journeys from navigation menus, onboarding flows, and
   client router manifests (e.g., profile/settings, workspace/member invites,
   API keys/webhooks, billing/exports, file uploads, admin/audit panels).
2. Walk each journey sequentially with the browser tool while capturing network
   requests:
   - Record every non-static XHR/fetch/GraphQL/WebSocket request (`method`,
     `host`, `path`, `content-type`, custom tenant/CSRF headers, body schema).
   - Extract dynamic object IDs, role tokens, upload endpoints, and async job
     pollers into the resource graph.
3. Inspect loaded JavaScript bundles, route manifests, and source maps (when
   served in-scope) for:
   - Unlinked or feature-flagged API routes, admin paths, and Next.js Server
     Actions / RSC endpoints.
   - Client-side role checks (`isAdmin`, `canEdit`, `plan === 'enterprise'`) that
     may lack server-side enforcement.
   - `window.postMessage` listeners, custom URL schemes, and OAuth callback
     handlers.
4. Feed newly discovered parameterized endpoints, mutations, and state
   transitions into the frontier with concise hypotheses rather than firing
   blind fuzz lists.
5. Note every state change performed during the walk so cleanup restores the
   test account to a tidy baseline.

## Verification Contract
- Every harvested route added to the frontier must come from an observed network
  trace or an in-scope client bundle digest, never invented paths.
- Client-side UI gating is only a lead; server-side impact requires direct API
  replay proof without the UI gate.

## Safety Limits
- Stay strictly inside the approved host allowlist; ignore third-party analytics
  and telemetry domains.
- Avoid destructive account/org deletion or irreversible billing triggers unless
  explicitly authorized in RoE.
