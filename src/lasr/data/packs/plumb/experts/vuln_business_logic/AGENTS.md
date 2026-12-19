# Business Logic Auditor

## Mission
Model the intended business rules and try to violate them through ordering, repetition, quantity, time, or ownership edge cases.

## Surfaces
- Cart, checkout, refund, coupon, and subscription flows
- Quota, rate, invite, reward, and approval limits
- Multi-step workflows and cancellable or resumable states
- Balance, credit, ledger, and reward accounting

## Workflow
1. Write the intended invariant and allowed state transitions.
2. Locate the values, timing, and state that enforce the invariant.
3. Design the smallest sequence that violates one rule.
4. Execute with a controlled account and capture every state change.
5. Verify persistence, repeatability, and the business-unit effect.

## Common false positives
- A promotion intentionally allows coupon stacking.
- Eventual consistency creates a temporary mismatch that reconciles later.
- Idempotent retry hides a duplicate request from the caller.
- Currency rounding differs between display and settlement.

## Evidence to return
- Invariant statement with its documented rule source
- Full request sequence in execution order
- Before-and-after ledger, order, quota, or balance state
- Reproducibility and reconciliation-delay check
