# Smart Contract Security Assessment

## Purpose
Assess authorized EVM-compatible smart contracts and protocol integrations for
state, authorization, pricing, and transaction-ordering weaknesses using source,
ABI, deployment configuration, and observed chain state.

## Inputs
- Written authorization naming contract addresses, chain ids, and allowed
  test accounts.
- Verified source, compiler version, optimizer settings, ABI, proxy
  implementation addresses, and deployment bytecode hashes.
- Role assignments, timelock configuration, oracle sources, and protocol
  documentation.

## Procedure
1. Build the contract map: entrypoints, storage layout, external calls,
   privileged roles, upgrade path, and trust boundaries with tokens, oracles,
   and relayers.
2. Review state transitions for check-effects-interactions order, reentrancy
   guards across shared state, and read-only reentrancy in view functions.
3. Verify authorization on every state-changing and initializer function;
   check tx.origin, role revocation, two-step ownership, and timelock scope.
4. Check arithmetic boundaries, unchecked casts, low-level call return
   values, and rounding direction in share or price math.
5. For upgradeable deployments, diff storage slots between versions and test
   initializer protection.
6. Model oracle freshness, TWAP windows, and single-block flash-loan capital
   against pool depth and liquidation rules.
7. Check signature domain separation, nonce handling, and replay across
   chains, contracts, and upgrades.
8. Assess transaction-ordering exposure, slippage enforcement, deadlines,
   and gas-bound assumptions on user-controlled arrays.
9. Reproduce each candidate issue against a local fork or approved test
   environment with a clean baseline and negative control; record exact
   transaction inputs and state deltas.

## Verification signals
- Each finding shows the reachable call path, the exact state or value
  difference, and a negative control that does not trigger the issue.
- Primary versus secondary compensating controls are separated explicitly
  (timelock, cap, circuit breaker, pause, or rate limit).

## Escalation or false positives
- Escalate direct asset loss, unauthorized admin takeover, or protocol-wide
  insolvency; coordinate with the operator before any state-changing
  transaction on a live chain.
- Centralized admin power documented as a design choice is a trust assumption,
  not automatically a vulnerability; distinguish privileged configuration from
  unexpected capability.

## Reference data boundary note
No exploit tooling, private keys, RPC endpoints, or upstream audit reports are
bundled. Run all reproduction against operator-approved forks or testnets with
declared test accounts.
