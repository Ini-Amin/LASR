# P4 Discriminator Review — Authorized Capabilities

- Phase: P4
- Review type: adversarial in-session review, followed by local HTTP integration and unit tests
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Date: 2026-12-15

## Review questions

1. Can a model alter authorization or scope?
2. Can a DNS name or external IP pass the local-lab gateway?
3. Can state-changing HTTP methods be issued?
4. Can redirects escape the approved origin?
5. Can request volume exceed the configured budget?
6. Does the kill switch block requests before a socket is opened?
7. Can a repository symlink escape the authorized root?
8. Can a finding be verified without immutable evidence and exact quotes?

## Findings and resolutions

### P4-D1 — Prompt-only authorization

**Risk:** A model may misinterpret or ignore natural-language scope instructions.

**Resolution:** Authorization is parsed into a typed context and enforced by code before repository access or network requests.

### P4-D2 — DNS and origin ambiguity

**Risk:** DNS rebinding, redirects or hostname normalization can move a request outside the approved target.

**Resolution:** The local gateway accepts only literal loopback IPs and exact scheme/host/port origins. Redirects are returned to the caller and never followed.

### P4-D3 — State-changing requests

**Risk:** A local test adapter could mutate a target or trigger destructive behavior.

**Resolution:** Only GET and HEAD are accepted. No request body, cookies, authentication headers or arbitrary headers are exposed.

### P4-D4 — Unbounded request volume

**Risk:** Autonomous retries can overload even a local lab.

**Resolution:** A rate governor and total request budget are checked before opening a connection. A kill-switch file is checked before and immediately before the request.

### P4-D5 — Evidence by assertion

**Risk:** A model could claim a vulnerability without proof.

**Resolution:** The independent verifier recomputes the evidence hash, requires proof level 3+, checks exact quotes, and rejects source-revision mismatch.

## Deferred items

- The gateway is an application-level egress boundary. OS/container network isolation remains a deployment requirement.
- The local adapter is unauthenticated and read-only; it does not support authenticated workflows or state-changing validation.
- This review was performed in-session, not by an independently spawned external agent.

## Acceptance

P4 is accepted for the prototype: time-bounded authorization, read-only source capability, loopback-only HTTP GET/HEAD gateway, kill switch, rate and request budgets, audit events, and deterministic evidence verification are implemented and tested.
