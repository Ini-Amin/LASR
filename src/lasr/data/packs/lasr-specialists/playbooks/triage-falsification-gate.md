# Triage and Falsification Gate

## Purpose
Eliminate false positives, duplicates, and non-qualifying claims before
promoting any candidate finding to `confirmed` or exporting a report.

## Seven-Question Falsification Gate
Answer all seven questions with ledger-backed evidence; a single "no" holds or
discards the candidate:

1. **Unprivileged Reachability:** Can an external or ordinary-privilege caller
   trigger this behavior without root, debugger, CDP, or stubbed components?
2. **Trust Boundary Crossed:** Does the behavior cross an explicit security or
   tenant boundary (e.g., cross-account data read/write, privilege elevation,
   policy bypass, integrity violation) rather than remaining self-scoped?
3. **Upstream Verification:** Is the issue reproducible against the real target
   rather than a local mock, stale cache, or broken test fixture?
4. **Known-Defect / Intentional Check:** Have upstream docs, changelog, known
   issues, and intentional feature specifications been checked so documented
   behavior or already-known defects are excluded?
5. **Differential Negative Control:** Does a paired baseline request differing
   only in the candidate variable behave cleanly (`negative_control_sha256`
   differs from `evidence_sha256`)?
6. **Minimal Verbatim Proof:** Is the proof backed by an exact contiguous quote
   (`<= 4000` chars) inside an externally observed evidence blob, with no
   agent-fabricated request metadata used as proof?
7. **Deterministic Replayability:** Can an independent reviewer replay the
   minimal request and reproduce the exact security-relevant delta?

## Automatic Downgrade / Rejection Triggers
- WAF/CDN block (`403`/`429`/`503`/challenge) interpreted as "safe" or "broken".
- Missing security headers, verbose version banners, or self-only UI issues
  without a proven boundary violation.
- Client-side-only state changes not accepted by the server.
- Non-deterministic effects where a clean retry fails to reproduce.

## Verification contract
- `caller_privilege` in `{anonymous, user, admin}`, `upstream_verified=true`,
  `stubbed_components=[]`, valid `evidence_sha256`, verbatim quote receipt with
  `status="verified"`, and distinct `negative_control_sha256`.
