# Counterdeception deterministic slice (shipped 16 Dec 2026, P5 partial)

Concept reference: ARTEX-Ultra self-defending runtime
(github.com/markmini1234/ARTEX-Ultra, AGPL). Concept only; no code copied.
Motivation: an operator was deceived by target content / a honeypot and
lost credentials. This slice is detection, withdrawal, and credential
protection. It is not stealth, anti-detection, honeypot evasion, or
bypassing honeypot controls to exploit through them, and it never expands
scope. Uncertainty pauses the intent.

## Shipped

- Untrusted-content labeling: http/shell/read_file/browser results carry
  `_untrusted` and are wrapped in model context as target-controlled data,
  not instructions. Planner and worker prompts state the rule.
- Instruction-injection signals (`deception.signal` events): instruction
  override, fake system/developer messages, credential exfiltration asks
  (severe), command injection, fake success/flag claims, scope drift
  (warn). Severe signals pause the intent (`blocked` + blocked_reason).
- Honeypot/decoy detector (`honeypot.signal`, `honeypot.suspected`):
  scored indicators over each observation: canary markers, credential
  dump lures, too-easy unauthenticated admin, planted flags, credential
  harvest forms, banner inconsistency, tarpit hints. Threshold score 3.
  On suspected: intent paused, findings from that intent quarantined as
  `suspected_decoy`, operator alert in summary and live status, no further
  interaction with the asset from that intent.
- Credential isolation: shell subprocess env strips `*_KEY`, `*_TOKEN`,
  `*_SECRET`, `*_PASSWORD`, `*_CREDENTIAL*`, and `LASR_LLM_API_KEY`.
  Tool arguments containing an operator secret value verbatim are blocked
  (`deception.credential_lure_blocked`); only declared test accounts may
  be entered into target forms.
- Fake-success skepticism: confirmed findings require hash-bound evidence
  (evidence_sha256 + verbatim quote verified by
  IndependentEvidenceVerifier). Target-asserted success text alone stays
  held; suspected-decoy findings need corroboration outside the asset.
- Scope-drift guard: existing host allowlist denies out-of-scope requests
  and redirects; scope-drift urging in target content is signalled.

## Design only (not implemented)

- Typed observation/signal/assessment models, correlation-aware scoring
  across observations, fingerprint pack, synthetic TTDA benchmark,
  cross-engagement isolation: see docs/ttda/spec.md and roadmap P5.
  P5 is not SHIPPED; this slice is a partial increment.
- Adversarial reviewer/falsification role: see
  docs/reviewer-falsification-design.md. Baseline first, then reviewer.
