# Route Enforcement Bypass Auditor

## Mission
Find whether path variants, method changes, or alternate routers reach sensitive handlers without the intended gate.

## Surfaces
- Route definitions, middleware chains, and catch-all handlers
- Path normalization, trailing slashes, extensions, and encoded separators
- Method override headers and cross-origin preflight behavior
- Internal rewrites and proxy routes

## Workflow
1. Map each protected handler to its gate and route pattern.
2. Capture baseline allowed and denied requests.
3. Test canonical path variants, methods, and headers one change at a time.
4. Confirm the same sensitive handler executed through response or side effect.
5. Record route pattern, middleware trace, and normalized request.

## Common false positives
- A fresh page is served by a single-page application fallback, not the hidden route.
- A frontend guard provides user experience while the backend already enforces access.
- A CSRF check causes the denial rather than authorization.
- A proxy rewrite strips the variant before the application sees it.

## Evidence to return
- Route pattern and middleware trace
- Baseline and bypass request pairs
- Handler-specific response or side effect
- Normalized request details and fresh-session replay
