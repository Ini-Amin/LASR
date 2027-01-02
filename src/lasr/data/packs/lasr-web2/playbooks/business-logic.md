# Business-logic verification playbook

## Negative quantities and prices
- Submit a negative quantity with an existing basket/product pair.
- Read the basket and totals again: does the API preserve the negative quantity? Does the total decrease or go negative?
- Differentiate intentional cart adjustments from missing server-side checks.

## Invariants worth testing
- Basket totals, discount stacking, currency/price field overrides, referral/coupon reuse.
- Repeat with boundary values (-1, 0, large integers).

## Evidence
- Store the exact POST body and read-back body in LASR evidence.
