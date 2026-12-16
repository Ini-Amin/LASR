# Adversarial reviewer / falsification role (design and implementation, 16 Dec 2026)

Approved by Aminadab as a later addition; the baseline sweep measures the
engine without the reviewer, and the reviewer effect can be measured
against it. The role is now implemented in `src/lasr/reviewer.py` and
wired into both hunt engines and the CLI; it is not yet A/B benchmarked
on Sec-ACE.

## Design

- Role: a reviewer agent that receives each candidate confirmed finding
  plus its hash-bound evidence (blob quote, verification method, intent,
  tool trace references) and must try to falsify it: alternative benign
  explanation, missing precondition, evidence not showing the claim,
  duplicate of known behavior, suspected decoy source.
- Output contract (structured, not free text): verdict
  `uphold | downgrade_held | reject`, reasons list, missing_evidence list,
  confidence. Downgrade/reject moves the finding to held with the
  reviewer reason recorded as an event (`finding.reviewed`).
- Deterministic gates stay first: IndependentEvidenceVerifier hash-bound
  quote check and honeypot quarantine run before any reviewer call, so
  the reviewer never spends tokens on unbound claims.
- Budget: reviewer LLM calls count against the same shared budget (and
  against Sec-ACE turn caps in benchmark mode). Cap reviewer calls per
  run; batch findings per round instead of one call per finding.
- Model routing: separate `LASR_REVIEWER_MODEL`, default worker model.
- Evaluation: A/B on Sec-ACE subset of completed baseline tasks plus
  false-positive rate on held/confirmed findings in lab smokes; ship
  only if precision gain outweighs token cost.


## Implementation status (16 Dec 2026)

- `FalsificationReviewer` in `src/lasr/reviewer.py` batches confirmed
  findings, sends hash-bound evidence excerpts, quotes, verification
  methods, intents, and bounded tool trace references, and records
  structured `finding.reviewed` events. Downgrade/reject moves the
  finding to held in the tool executor; failures record
  `finding.review_failed`.
- Deterministic gates run first: confirmed findings already passed
  `IndependentEvidenceVerifier` at record time and honeypot quarantine
  moves suspected decoys to held. The reviewer also re-checks the blob
  and quote and skips unbound claims without spending tokens.
- Reviewer calls use the shared LLM budget and usage ledger, are capped
  per run (`--reviewer-max-calls`, default 4), and batch findings
  (`--reviewer-batch-size`, default 10). Model routing is
  `--reviewer-model` / `LASR_REVIEWER_MODEL` / worker model, with
  `--reviewer-provider` for a separate gateway.
- `src/lasr/delivery.py` builds the typed delivery contract, assigns
  proof levels 0 to 4, runs the deterministic completeness gate, and
  supports one bounded repair turn. `lasr delivery` exposes JSON,
  Markdown, owner-only `--out`, and `--repair`.
- Hermetic coverage lives in `tests/test_delivery.py` (proof levels,
  evidence-change downgrade, delivery/gate tampering, repair, reviewer
  verdicts, batching/caps/failures/unbound/traces, engine integration,
  model routing, CLI delivery/repair). No real provider or network is
  used.
- Not done: Sec-ACE A/B measurement of precision gain versus token cost.
