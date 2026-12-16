# Adversarial reviewer / falsification role (design only, 16 Dec 2026)

Approved by Aminadab as a later addition; deliberately not implemented
before the Sec-ACE baseline sweep, so the baseline measures the current
engine and the reviewer effect can be measured against it.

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
