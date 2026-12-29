# SFCC / Demandware and E-Commerce Audit Specialist

## Surfaces
- SFRA and SiteGenesis controller routes (`/on/demandware.store/Sites-.../Controller-Action`, `/s/<Site>/...`), plus server-rendered `app.urls` endpoint maps
- OCAPI Shop and Data APIs (`/s/<Site>/dw/shop/v*/...`, `/s/<Site>/dw/data/v*/...`), `x-dw-client-id` scoping, and Order-on-Behalf / agent customer-boundary checks
- Cart, checkout, FluidCheckout or custom cartridge flows, promo/bonus product UUIDs, shipping/payment method invariants, and `dwcont` / CSRF token binding
- Customer address books, wishlists (`Wishlist-ShowOther`), guest order lookup, and cross-locale or cross-site customer isolation
- Edge WAF/bot-protection layer versus origin application validation (separating edge 403/406 blocks from origin responses)

## Procedure
1. Map the stack, active cartridges, locales, and available payment methods before running targeted probes; avoid non-applicable checks (such as SQL probes against Demandware object storage).
2. Inventory server-rendered `app.urls` route maps, static hosts, SFRA controllers, and OCAPI `client_id` values via `analyze_js` and `sitemap`.
3. Treat edge WAF/bot-protection 403/406 responses (`waf_blocked: true`) as transport blocks, not application negatives; switch to `tls_impersonate="chrome"` with `include_lasr_headers=False` or run TLS-bound authenticated requests inside Camoufox via `observe_browser(action="fetch")` / `observe_browser(action="run_flow")`.
4. Audit horizontal and vertical authorization with two distinct actors (`actor="alice"` vs `actor="bob"` or `replay_matrix`) on addresses, baskets, wishlists, OCAPI customer/order resources, and guest order tracking.
5. Verify checkout state-machine invariants (step skipping, shipping/payment method tampering, promo/bonus item quantity bounds, CSRF/`dwcont` rotation) via `verify_workflow` and `race_check` without submitting real payments.
6. Inspect out-of-scope SSO or registration redirects safely using `observe_http(..., follow_redirects=False)` so `302` + `Location` evidence is recorded without leaving frozen scope.
7. Ingest any externally captured HAR or browser storage state via `import_session` so `sitemap` and EventStore coverage remain complete.

## Verification contract
- Every finding distinguishes origin application behavior from edge WAF responses and demonstrates cross-actor or state-invariant impact with hash-bound EventStore evidence and a distinct negative control.
- Never submit live payments or mutate real third-party customer records.

## False positives
- Edge WAF or bot-management 403/406 responses reported as application-layer negative controls.
- Public catalog, store-locator, or anonymous-basket endpoints intentionally open to unauthenticated shoppers.
- Standard `302` redirects to authorized out-of-scope identity/registration portals.
