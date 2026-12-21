# Phase 5 implementation plan

Date: 2026-12-21
Spec: `docs/superpowers/specs/2026-12-21-phase5-depth-design.md`

Work on branch `full`. Runtime changes live under `src/lasr`; tests and docs
stay on `full`. Preserve untracked `Fix.md` and
`docs/superpowers/plans/2026-12-20-runtime-hardening-p8.md`. Commit messages
must not name external reference repositories. No em dashes in new docs.

## Task 1: Surface chaining in planner context and CLI

Files:
- `src/lasr/team.py`
- `src/lasr/cli.py`
- `tests/test_surface_chaining.py`

Steps:
1. Add bounded `_attack_chains_view(limit)` in `TeamEngine` using
   `derive_attack_chains`.
2. Include `attack_chains` in planner snapshots and the planner prompt
   guidance; add read-only `attack_chain` planner tool.
3. Include `attack_chains` in snapshot compaction paths.
4. Add CLI `lasr chains --db --run-id --limit --json`.
5. Test planner snapshot and tool output contain bounded chains and CLI text
   and JSON output.

## Task 2: Cost and context calibration reporting

Files:
- `src/lasr/budget.py`
- `src/lasr/cli.py`
- `tests/test_budget.py`

Steps:
1. Extend `BudgetLedger.summary(objective_id=...)` with confirmed findings,
   held findings, and cost per confirmed finding from run-scoped
   `hunt.finding` events.
2. Print finding economics in `lasr usage` text output when run-scoped.
3. Test run isolation, zero-finding null economics, and two-finding average.
4. Keep existing context compaction and TaskDAG calibration tests passing.

## Task 3: Dense testing playbooks

Files:
- `src/lasr/data/packs/plumb/playbooks/*.md`
- `src/lasr/data/packs/manifest.json`
- `src/lasr/cli.py` documentation in `docs/bundled-packs.md`
- `tests/test_packs.py`

Steps:
1. Author 20 dense playbooks with inputs, ordered tests, verification proof,
   false positives, and safety notes.
2. Add manifest items with checksums, byte sizes, titles, tags, and kind
   `playbook`; update pack count and docs.
3. Test pack verification, playbook count, search ranking, and chunk read.

## Task 4: Data-handling documentation

Files:
- `docs/threat-model.md`

Steps:
1. State explicitly that `events.payload_json` is plaintext JSON at rest.
2. Note evidence blob encryption exists but event payloads do not use it yet.
3. Direct operators to filesystem permissions and disk encryption.

## Task 5: Verification and delivery

Steps:
1. Run focused tests, then `ruff check src tests`, `mypy src/lasr`, and full
   `pytest` with proxy variables unset.
2. Commit on `full` with a message that omits external reference names.
3. Mirror runtime `src/lasr` changes to `main` and push both branches.
