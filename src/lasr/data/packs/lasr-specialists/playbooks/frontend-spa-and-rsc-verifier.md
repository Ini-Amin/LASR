# Frontend SPA, Next.js & RSC Boundary Verifier

## Target Surface
Modern JavaScript frontends and full-stack meta-frameworks: Next.js App Router,
React Server Components (RSC), Server Actions, Nuxt/SvelteKit/Remix edge
middlewares, client bundles, and CDN/ISR caching layers.

## Inputs
- Target web origin, observed HTML/JS chunks, `_next/static` or Vite manifests,
  and authenticated + unauthenticated identities.

## Test Order
1. **Middleware vs Route Auth Desync:**
   - Identify routes gated in edge middleware vs route handlers.
   - Check path normalization differences (trailing slash, uppercase/lowercase,
     encoded segments, `/_next/data/...`, rewrite destinations) and direct
     invocation of internal route handlers or Server Actions (`Next-Action`
     header) with stripped or mismatched cookies.
2. **RSC Flight & Server Action Boundaries:**
   - Inspect RSC responses (`Accept: text/x-component` or `?__rsc`) for
     over-serialized server props (private IDs, email/billing metadata, internal
     flags) leaked outside rendered DOM.
   - Replay observed Server Actions directly as an unprivileged or second-tenant
     identity to verify server-side authorization and schema validation.
3. **CDN / ISR Cache-Key Confusion:**
   - Compare responses for authenticated vs unauthenticated requests on dynamic
     pages and static-looking suffixes; verify `Cache-Control`, `Vary`, and
     whether unkeyed headers (`X-Forwarded-Host`, `X-Original-URL`, `RSC`) poison
     or split cached payloads using an isolated cache-buster query param.
4. **Client-Side Trust Boundaries:**
   - Audit `window.postMessage` handlers (missing strict `event.origin` check,
     wildcard regex `origin.includes(...)`, `innerHTML`/navigation sinks).
   - Check client-side sanitizer boundaries (markdown/HTML renderers, DOM
     clobbering of global config vars, unsafe `returnTo`/`callbackUrl` redirects).

## Verification Proof
- Raw HTTP/browser evidence showing unauthorized data/action across an auth or
  tenant boundary, or reproducible script execution/cache bleed on a unique
  cache-buster URL, paired with a clean negative control.

## False Positives to Eliminate
- Public build IDs, public publishable keys (Stripe `pk_`, Firebase client config
  when Firestore rules enforce auth), or source maps without sensitive leakage.
- Client-side UI unlock that fails with `401`/`403` when the backing API is called.

## Safety Limits
- Always isolate cache-poisoning probes with a unique cache-buster parameter so
  other users are never affected.
