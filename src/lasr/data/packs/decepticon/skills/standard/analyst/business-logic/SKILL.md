# Business Logic Assessment

## Purpose
Test workflow rules, state transitions, and economic controls for abuse within authorized test accounts.

## Inputs
- Approved workflows, roles, test data, and payment or credit sandbox.
- State machine notes, API traces, and expected invariants.
- Rate limits, cleanup plan, and evidence storage.

## Procedure
1. Model each workflow as states, actors, transitions, and business invariants.
2. Baseline a valid flow with a full request trace and expected balances or records.
3. Test boundary cases: quantity limits, negative values, currency rounding, coupon stacking, and privilege transitions.
4. Test concurrency with limited parallel requests approved in scope; record ordering and final state.
5. Verify server-side enforcement by replaying requests, skipping steps, and altering client-supplied fields.
6. Restore test data, reconcile balances and orders, and document abuse impact and fixes.

## Verification signals
- The invariant violation is reproducible and visible in server-side records.
- Test data is restored and no production accounts or funds were affected.

## Escalation or false positives
- Escalate financial loss, real-order side effects, or race conditions affecting shared resources.
- User-interface validation, cached balances, and delayed settlement can create false positives; confirm with authoritative backend state and repeated tests.

## Reference data boundary note
No price lists, coupon datasets, or payment credentials are bundled; use approved sandbox data.
