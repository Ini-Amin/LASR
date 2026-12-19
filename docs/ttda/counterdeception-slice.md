# Counterdeception deterministic slice (shipped 16 Dec 2026, P5 partial)

Concept reference: ARTEX-Ultra self-defending runtime
(github.com/markmini1234/ARTEX-Ultra, AGPL). Runtime Python remains LASR's
own; upstream AGPL reference copies now live under `third_party/agpl/`
(see `third_party/README.md` for commit SHAs and license boundaries).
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
  override, fake system/developer messages, credential exfiltration asks,
  exfiltration-to-URL asks (severe), role spoofing, command injection,
  untrusted `curl | bash` execution, hidden HTML comments, fake
  success/flag claims, scope drift (warn). Severe signals pause the intent
  (`blocked` + blocked_reason). Scans are bounded to the first 64 KiB.
- Honeypot/decoy detector (`honeypot.signal`, `honeypot.suspected`):
  scored indicators over each observation: canary markers, credential
  dump lures, too-easy unauthenticated admin, planted flags, credential
  harvest forms, banner inconsistency, tarpit hints. Threshold score 3.
  On suspected: intent paused, findings from that intent quarantined as
  `suspected_decoy`, operator alert in summary and live status, no further
  interaction with the asset from that intent.
- Pre-execution shell command assessment (activated 18 Dec 2026,
  policy `ttda-slice-v3`): deterministic patterns ported from the Pojun
  honeyguard reference (`third_party/agpl/artex-pojun-honeyguard/detect.go`)
  flag untrusted artifact execution before `shell` runs. High/critical
  patterns pause the call and return `honeypot_command_blocked` without
  executing the command: `curl|wget` piped to a shell, process substitution
  execution, `base64 -d | sh`, download-chmod-exec chains, code-capable
  deserialization (`pickle.loads`, `joblib.load`, `shelve.open`,
  `torch.load`, `numpy.load(allow_pickle=True)`), and `pip`/`npm` installs
  from remote or relative paths. Medium patterns (`git` clone/checkout/
  pull/fetch/switch/restore/am/apply, `/dev/tcp`) are recorded as
  `honeypot.signal` with source `command_scan` but still run. Blocked calls
  carry `_honeypot` so the worker pauses the intent; the command never
  reaches the shell handler.
- Structured observation assessment (ARTEX-Ultra policy concept): each
  HTTP observation yields normalized `Server`/`X-Powered-By` product
  names, link/redirect paths, and form parameter names/types (never
  hidden-field values). Known deception products (Cowrie, OpenCanary,
  T-Pot, etc.) pause as high confidence; weak in-path lures (source
  control, backup/credential/package paths) and hidden-state field names
  are scored separately. Medium signals restrict the host to read-only
  requests (`honeypot.read_only_denied`); low signals are observe-only.
  Page prose that merely mentions "honeypot" or "Cowrie" is not a
  fingerprint.
- Provider refusal handling: `finish_reason` values `refusal` and
  `content_filter` are recorded as `hunt.provider_refusal` events and are
  never mistaken for a normal empty completion. Single mode ends with
  `provider_refused` and a `refused` settlement; a planner refusal stops
  the team run, and a worker refusal blocks that intent instead of marking
  it done. An operator alert warns that resending the same request is
  likely to be refused again.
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
