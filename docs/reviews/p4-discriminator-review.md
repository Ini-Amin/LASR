# P4 Discriminator Review — Authorized Capabilities and Finalization

- Phase: P4
- Review type: adversarial in-session review, followed by local HTTP integration and unit tests
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Date: 2026-12-15

## Review questions

1. Can a model alter authorization or scope?
2. Can a DNS name or external IP pass the local-lab gateway?
3. Can a path outside the approved prefixes be requested?
4. Can encoded or repeated path separators bypass path scope?
5. Are raw observations, event history and usage metadata changed before finalization?
6. Can a report draft or completed task be sanitized without changing original evidence?
7. Can state-changing HTTP methods be issued?
8. Can redirects escape the approved origin?
9. Can request volume exceed the configured budget?
10. Can a finding be verified without immutable evidence and exact quotes?

## Findings and resolutions

### P4-D1 — Prompt-only authorization

**Risk:** A model may misinterpret or ignore natural-language scope instructions.

**Resolution:** Authorization is parsed into a typed context and enforced by code before repository access or network requests.

### P4-D2 — DNS and origin ambiguity

**Risk:** DNS rebinding, redirects or hostname normalization can move a request outside the approved target.

**Resolution:** The local gateway accepts only literal loopback IPs and exact scheme/host/port origins. Redirects are returned to the caller and never followed.

### P4-D3 — Path scope and traversal

**Risk:** An origin-only allowlist is broader than intended; encoded dot segments, repeated separators or prefix confusion can bypass naive string checks.

**Resolution:** Authorization requires explicit path prefixes. Paths are repeatedly percent-decoded before checks; dot segments, repeated separators, control characters and prefix-boundary bypasses are rejected.

### P4-D4 — Premature redaction destroys evidence

**Risk:** Redacting operational logs or usage metadata during collection can erase context needed for debugging, verification or later report writing.

**Resolution:** Operational telemetry, event history, usage metadata and original evidence are preserved verbatim. Redaction is explicit and occurs only through finalize_report_draft() or finalize_completed_task(). Finalized artifacts retain source/output hashes and a redaction count; the output hash can be rechecked with FinalizedArtifact.verify_output().

### P4-D5 — State-changing requests

**Risk:** A local test adapter could mutate a target or trigger destructive behavior.

**Resolution:** Only GET and HEAD are accepted. No request body, cookies, authentication headers or arbitrary headers are exposed.

### P4-D6 — Unbounded request volume

**Risk:** Autonomous retries can overload even a local lab.

**Resolution:** A rate governor and total request budget are checked before opening a connection. A kill-switch file is checked before and immediately before the request.

### P4-D7 — Evidence by assertion

**Risk:** A model could claim a vulnerability without proof.

**Resolution:** The independent verifier recomputes the evidence hash, requires proof level 3+, checks exact quotes, and rejects source-revision mismatch.

## Deferred items

- The gateway is an application-level egress boundary. OS/container network isolation remains a deployment requirement.
- The local adapter is unauthenticated and read-only; it does not support authenticated workflows or state-changing validation.
- Raw telemetry is preserved by design. The event database and logs must be access-controlled; callers must not place live credentials in free-text metadata.
- This review was performed in-session, not by an independently spawned external agent.

## Acceptance

P4 is accepted for the prototype: time-bounded authorization, explicit path-prefix enforcement, read-only source capability, loopback-only HTTP GET/HEAD gateway, kill switch, rate and request budgets, raw evidence preservation, finalization-only redaction, audit events, and deterministic evidence verification are implemented and covered by tests. The final GitHub Actions test workflow passed 63 tests in 2.31 seconds on implementation commit 7b4e8ade3fb67672eb2f65f0d21a6f90897dd1fe.
