# Race condition and business logic playbook

## Use when
Actions involve limited resources, coupons, balances, invitations, votes,
refunds, withdrawals, password resets, or one-time validation. Look for
check-then-act flows and client-trusted amounts.

## Identify the invariant
Write the expected invariant before testing, for example: one coupon redeem
per account, balance never below zero, one vote per user, refund not above
paid amount, or invite link single use.

## Concurrency test
1. Prepare state so the action is allowed once. Record the request that
   performs the action and the validation response that precedes it.
2. Send a small bounded burst of near-simultaneous identical requests using
   separate connections. Use the runtime burst tool or an external loop; keep
   concurrency modest and within negotiated rate limits.
3. Compare the number of successes to the number of allowed outcomes, then read
   the resource state as the owner to confirm the effect.
4. For multi-step flows, reorder or skip steps: confirm before payment, apply
   coupon after quote, reset token reuse, or finalize before validation.
5. Test parameter tampering on amounts, currency, quantity, user ids, and
   status fields. Confirm server-side truth via a read-only balance or order
   lookup, not just the immediate response.

## Verification
- Store each concurrent response and a post-test state read.
- Quote the duplicated state: two orders, negative balance, extra votes, or
  multiple redemptions.
- Use a single-request baseline to show the action normally succeeds once.

## False positives
- The server returns success for queued requests that are later rejected; only
  the state read counts.
- Idempotency keys were reused by your client and merged requests.
- The resource is intentionally multi-use or unlimited for this account tier.
- Eventual consistency delayed the state read; wait briefly and re-read once.

## Safety
- Keep bursts bounded and log timing. Avoid draining balances or exhausting
  scarce inventory; use the smallest amount needed to prove duplication.
