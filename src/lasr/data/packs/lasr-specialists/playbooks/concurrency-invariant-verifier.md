# Concurrency and Business-Logic Invariant Verifier

## Purpose
Audit state machines, quotas, idempotency keys, and single-use invariants under
bounded concurrent execution while keeping side effects minimal and reversible.

## Methodology
1. **Model the Invariant:** Explicitly write down the rule that must hold
   (e.g., a single-use token redeems at most once; balance/quota never drops
   below zero; workflow steps cannot skip required approval states).
2. **Establish Sequential Baseline:** Run one benign transition and confirm
   that a second sequential replay is properly rejected (this serves as the
   negative control proving the invariant is normally enforced).
3. **Bounded Concurrency Check:** Use `http_burst` with a small, policy-capped
   concurrency count (`count <= 5`) on a dedicated test fixture/account under
   the approval gate to detect missing row locks, optimistic-lock races, or
   non-atomic check-then-act gaps.
4. **State-Machine Transitions:** Test out-of-order steps, parameter tampering
   on totals/quantities/currency/roles, and replay of idempotency keys with
   modified payloads.
5. **Cleanup and Reconciliation:** Reverse test state, verify final ledger
   consistency, and confirm whether duplicate side effects actually committed
   server-side rather than merely returning concurrent `200` responses before
   deduplication.

## Verification contract
- Prove actual persisted state divergence (e.g., two distinct committed records
  or post-burst balance/count readback) plus sequential negative control.

## False positives
- Multiple `200 OK` responses that are idempotent replays returning the exact
  same single created resource ID.
- Transient `429`/`503` rate-limit responses mistaken for logic errors.
