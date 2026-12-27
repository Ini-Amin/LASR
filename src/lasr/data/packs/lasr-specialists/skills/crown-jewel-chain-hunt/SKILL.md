# Crown-Jewel & Vulnerability Chaining Skill

## Purpose
Shift assessment effort from isolated low-impact checklist hits toward
threat-model-first verification of high-value security invariants and concrete
multi-step chains.

## Crown-Jewel Priority Map
1. **Authentication & Account Takeover:** OAuth/OIDC/SAML federation, password
   reset, magic links, MFA enrollment/recovery, session fixation/rotation.
2. **Tenant & Privilege Isolation:** Cross-org read/write, role escalation,
   impersonation/support endpoints, shared async exports/webhooks/search.
3. **Money, Quota & Entitlements:** Checkout/billing state transitions, credits,
   coupons, seat limits, metered API quota enforcement.
4. **Code, Parser & Egress Boundaries:** Template/command/deserialization sinks,
   server-side URL fetchers (SSRF), file converters/parsers, CI/CD or agent tool
   invocations.

## Chaining Patterns (Only Report Proven Chains)
- **Open Redirect -> OAuth/SSO Token Leakage:** Prove `redirect_uri` or `next`
  carries a live authorization code or fragment token to a controlled sink.
- **Self-XSS + Session/CSRF Primitive -> Victim Execution:** Prove how a victim
  is transitioned into the attacker-controlled state without manual pasting.
- **Partial Info Leak -> Authorization Bypass:** Prove a leaked UUIDv1/sequential
  ID, invite token, or internal header unlocks an unauthorized cross-boundary
  action.
- **Cache/Edge Desync + Personalized Response -> Session/Data Exposure:** Prove
  a second unauthenticated identity receives a cached private response.
- **Parser Differential -> Auth/WAF/Allowlist Bypass:** Prove proxy/gateway and
  origin interpret path, host, content-type, or XML/JSON keys differently to
  reach a restricted handler.

## Procedure
1. Before closing any low/medium anomaly (redirect, CORS wildcard, self-XSS,
   minor leak, header reflection), spend a bounded chaining budget (at most 1-2
   targeted intents) testing whether it unlocks a crown-jewel invariant.
2. Work backwards from the crown jewel: identify the exact precondition needed
   to break the invariant, then query blackboard facts for primitives already
   observed.
3. Prove the full chain end-to-end with raw HTTP/browser receipts; never stitch
   unverified "could potentially" links together.

## Verification Contract
- A chained finding must include reproducible receipts for every link in the
  chain plus a clear negative control showing the protected path fails closed
  without the chain.

## Safety Limits
- Keep chain proofs minimal and non-destructive (e.g., prove read access to your
  own second test account or benign canary marker, never real user data).
