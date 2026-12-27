# Payment, Billing & Quota Logic Verifier

## Target Surface
Checkout flows, subscription tiers, credit/wallet ledgers, coupons/referrals,
refunds/cancellations, billing webhooks, and feature/seat quota enforcement.

## Inputs
- Authorized sandbox/staging billing target or researcher-owned test account
  with non-production test payment fixtures (only as permitted by program RoE).

## Test Order
1. **State-Machine & Step Skipping:**
   - Map every state transition (`draft -> pending -> paid -> provisioned ->
     refunded`).
   - Replay downstream fulfillment or entitlement endpoints with an unpaid,
     canceled, or mismatched-tier order/session ID.
2. **Numeric, Currency & Rounding Invariants:**
   - Check server-side validation for negative quantities, zero/fractional units,
     integer overflow, client-supplied `price`/`discount`/`currency` fields, and
     currency conversion rounding edge cases.
3. **Coupon, Credit & Referral Abuse:**
   - Test applying the same single-use coupon/referral multiple times via
     case/whitespace variants, parallel concurrent requests (race condition), or
     partial refund loops where credit is not clawed back.
4. **Quota, Seat & Plan-Gate Enforcement:**
   - Identify paid-tier gates enforced in the UI (extra seats, API rate tier,
     SSO, private projects, export limits) and replay the underlying API/GraphQL
     mutations directly from a free-tier account.
   - Test parallel creation near the quota cap (`N-1` -> burst 5 creates) to
     verify atomic quota accounting.
5. **Billing Webhook Integrity (when in-scope/whitebox):**
   - Check signature verification (`Stripe-Signature` / HMAC constant-time
     compare), timestamp tolerance, and event ID idempotency against replay.

## Verification Proof
- Before/after account entitlement, ledger balance, or quota state proving an
  unauthorized financial or plan-invariant violation on a test account, paired
  with a clean rejection on a valid baseline boundary check.

## False Positives to Eliminate
- Client-side DOM price edits that the server ignores at authoritative checkout.
- Intentional promotional grace periods or documented soft limits.

## Safety Limits
- Never use real third-party payment instruments or trigger irreversible real
  charges on production; follow program RoE billing-test rules strictly.
