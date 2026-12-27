# Web3 contract audit playbook

Dense offline checklist for one contract or one protocol flow. Use with
`skill=smart-contract` and `specialist=web3_auditor` in an authorized run.

## 1. Scope and inventory
- Pin chain id, deployed addresses, verified source hashes, compiler version,
  optimizer runs, and proxy implementation addresses.
- List all privileged roles, timelocks, pause switches, and upgrade keys.
- Record external dependencies: tokens, oracles, bridges, relayers, and AMMs.

## 2. State and call graph
- Map every external call with its target type and whether it is trusted.
- Mark state reads and writes around each external call to test
  check-effects-interactions order.
- Check view functions used by other contracts for read-only reentrancy.

## 3. Authorization and initialization
- Enumerate state-changing functions with no access modifier or `tx.origin`.
- Check initializer replay on proxy, implementation, and cloned instances.
- Verify two-step ownership, role grant/revoke, and timelock coverage.

## 4. Arithmetic and low-level calls
- Search `unchecked`, narrowing casts, and `abi.decode` assumptions.
- Check return values of `call`, `delegatecall`, `staticcall`, and `send`.
- Verify rounding favors the protocol on deposits, withdrawals, and shares.

## 5. Upgrade safety
- Diff storage variable order and types between implementation versions.
- Confirm upgrade cannot hit an uninitialized or arbitrary address.
- Check upgrade events and timelock delay against documented policy.

## 6. Pricing and flash loans
- Identify price derived from a single pool reserve or short TWAP.
- Check feed heartbeat, stale round, min/max answer, and decimals.
- Model a one-block capital spike against pool depth and borrow caps.

## 7. Signatures and replay
- Verify EIP-712 domain includes chain id and verifying contract.
- Check nonce consumption before effects and deadline enforcement.
- Test digest reuse across chains, proxies, and permit variants.

## 8. Ordering and liveness
- Identify check-then-act steps exposed to mempool reordering.
- Verify slippage bounds and deadlines on swap and settlement paths.
- Check loops scaled by user-controlled arrays and push-payment griefing.

## 9. Proof and negative control
- Reproduce on an approved fork or testnet with declared test accounts.
- Capture transaction calldata, block state before/after, and an unaffected
  baseline call as negative control.
- Separate confirmed asset-impact bugs from design trust assumptions.
