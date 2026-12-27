# Round 8 — wide-scope attention control

Date: 2026-12-27. Base: `b9149c8` (`origin/main`).

An external observation (Marius du Preez, `@mdp_sec`) noted that throwing an
entire wildcard scope at one agent hunt starves most targets: one noisy app
consumes roughly three quarters of worker effort while over half the hosts
get fewer than three checks. Splitting into launch groups of 3 to 5 related
hosts fixes it without paying for a separate planner per subdomain.

This was validated against LASR at `b9149c8`:

- No launch grouping existed; `HuntScope.build` kept wildcard entries as one
  allowlist and `add_intent` had no host binding.
- Budgets were global per run/intent (`BudgetLimits`, `ScopedBudgetBook`);
  `PolicyGate.max_requests_per_host` capped HTTP traffic only, not worker
  attention.
- `CoverageMatrix` recorded empty cells but `frontier.build_frontier` only
  built cells for observed endpoints, so untouched hosts produced zero
  frontier cells and could not trigger `frontier_gate_conclude`.

## Implementation (clean-room, stdlib-only)

| Component | Behavior |
|---|---|
| `src/lasr/host_groups.py`, `lasr launch-groups` | Deterministic offline partition of known concrete hosts into balanced 3-5 host groups ordered by parent domain; prints ready `lasr hunt --scope ...` commands; flags unresolved wildcards |
| `src/lasr/attention.py` | Event-derived per-host ledger (`intents`, `tool_calls`, `checks`, `findings`, `effort`, `share`), `AttentionPolicy`, `assess_host_starvation`, `admit_intent`, `claim_penalty` |
| `src/lasr/team_planner.py` | Rejects new intents over a host's attention cap with `hunt.host_attention_rejected` |
| `src/lasr/team_scheduler.py` | Defers dominant-host intents during rebalance, emits `hunt.host_starvation`, and extends the first `conclude` veto to under-checked concrete hosts |
| `src/lasr/engine.py`, `cli.py` | `HuntConfig` fields (`host_attention`, `attention_max_share`, `attention_min_checks_per_host`, `launch_group_size`, intent/tool caps), CLI `--host-attention/--no-host-attention`, `--attention-max-share`, `--attention-min-checks`, `--launch-group-size`, and `lasr host-attention` |

Defaults: attention guard on, `max_share=0.75`, `min_checks_per_host=2`,
6 intents and 40 tool calls per host. Single-host scopes are unaffected
(dominance/starvation requires at least two concrete hosts). A second
`conclude` still explicitly accepts an open frontier or under-checked hosts,
and the run summary records `frontier_open`.

## Verification

New `tests/test_host_attention.py` (7 tests) covers launch-group balancing,
wildcard + observed-host planning, dominant/starving detection, cap admission,
CLI text/JSON, config validation, and planner cap rejection. All existing
team, engine, coverage, frontier, and CLI coverage tests pass. Full 161-file
suite run in batches; see `~/.cache/lasr-audit/batches-r10-*.log`.
