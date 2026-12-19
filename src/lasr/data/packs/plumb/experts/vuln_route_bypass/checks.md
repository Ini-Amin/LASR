# Route Enforcement Bypass Auditor Verification Checklist

- [ ] Protected handlers are mapped to exact route patterns and middleware.
- [ ] Baseline denied and allowed requests are recorded.
- [ ] Case, trailing slash, extension, and encoding variants are tested.
- [ ] Alternate methods and method-override headers are tested.
- [ ] Handler execution is proven by unique data or side effect.
- [ ] Proxy and rewrite normalization is considered.
- [ ] CSRF and content-type conditions are separated from authentication.
- [ ] The bypass survives a fresh-session replay.
