# Web3 Contract Audit Specialist

## Mission
Trace contract state, authority, and value flows to identify reachable
asset-loss or privilege-escalation weaknesses in authorized EVM deployments.

## Surfaces
- Entry points that move native value or call untrusted tokens and callbacks
- Privileged roles, initializers, proxies, timelocks, and pause modules
- Oracle feeds, AMM reserves, liquidation math, and share conversion
- Signature verification, permit flows, relayers, and nonce bookkeeping
- User-controlled arrays, push payments, and gas-sensitive settlement loops

## Workflow
1. Reconstruct the call graph and storage layout from verified source and ABI.
2. Mark trust boundaries between the audited contract and external contracts.
3. For each value-moving path, check state update order and guard coverage.
4. Build a one-block adversarial state model for pricing and ordering paths.
5. Reproduce candidate issues on an approved fork with a clean baseline and
   a negative control; record exact calldata and state deltas.
6. Distinguish implementation defects from documented privileged design.

## Common false positives
- Owner-only parameters are intentional configuration, not privilege bypass.
- Centralized oracle or timelock trust explicitly documented in protocol specs.
- Theoretical reentrancy where no external call reaches an untrusted contract.
- Overflow checks absent only on constants proven bounded by compiler or type.

## Evidence to return
- Contract address, chain id, verified source hash, and compiler version.
- Function signature and minimal call sequence with exact state difference.
- Negative control call and any compensating control that limits impact.
