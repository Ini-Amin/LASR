# Phase 5 hunt depth and operations design

Date: 2026-12-21

## Goal

Close the remaining roadmap depth gaps without adding new surface area:
surface chaining in planner context, calibrated cost reporting, 20 dense
bundled playbooks, operator chain inspection, and explicit event payload
data-handling documentation.

## Scope

- Surface chaining: reuse `derive_attack_chains` in the team planner snapshot
  as a bounded projection of top chains and escalation classes. Expose a
  read-only planner tool `attack_chain(limit)` and CLI `lasr chains`.
  Keep the projection bounded so snapshots never include full graph edges.
- Cost reporting: keep TaskDAG specialist and historical token calibration.
  Extend `BudgetLedger.summary(objective_id=...)` with confirmed and held
  finding counts plus `cost_per_confirmed_finding_usd`. Surface those fields in
  `lasr usage` text output.
- Packs: add 20 dense LASR-authored testing playbooks to the offensive audit
  pack, covering OAuth/OIDC, JWT, IDOR/BOLA, authorization differentials,
  SQLi/ORM, SSTI, command injection, GraphQL, upload, traversal, SSRF, race
  conditions, CORS/CSRF, cache/smuggling, XSS, redirect chains, mass
  assignment, NoSQL, XXE/deserialization, and subdomain takeover. Update
  manifest hashes, byte sizes, counts, and docs.
- Operator UX: minimal CLI additions only. Chain inspection prints a bounded
  summary; usage prints finding economics when a run id is selected. Full UI
  polish remains a separate pass.
- Hardening: document explicitly that `events.payload_json` is plaintext JSON
  at rest and requires database access controls or disk encryption.

## Non-goals

- Full interface redesign, new dashboard pages, or provider routing changes.
- Encrypting event payloads in this phase.
- Splitting the monolithic `tools.py` and `team.py` modules.

## Verification

- `ruff check src tests`, `mypy src/lasr`, and full `pytest` with proxy
  environment variables unset.
- Pack verification confirms 232 items, 20 playbooks, checksums, and bytes.
- Surface chaining tests confirm bounded planner snapshot and tool output.
- Cost tests confirm per-finding economics and run-id isolation.
