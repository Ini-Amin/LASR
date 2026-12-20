# P7 Discriminator Review - Autonomous Research Runtime

- Phase: P7
- Review type: adversarial in-session implementation review (not an independent external audit)
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Release implementation revision: `adee63b4723333af2229cfc02ae59c758fc86c72`
- Date: 2026-12-21

This review checks the P7 implementation against the roadmap acceptance criteria. It does not claim a full operator approval UI, a production crash-recovery guarantee, or a vulnerability-discovery benchmark score.

## Artifacts reviewed

- `src/lasr/task_runtime.py` - task state machine, scoped budgets, budget book, disposable workspace, patch validation, capability registry, duplicate action cache.
- `src/lasr/team.py`, `src/lasr/engine.py`, `src/lasr/runtime_context.py` - task DAG planning, worker execution, checkpoints, context wiring, budgets, resume handling and approval integration.
- `src/lasr/tools.py`, `src/lasr/gate.py`, `src/lasr/delivery.py` - capability routing, policy enforcement, approval modes, evidence gates and verified-only report drafts.
- `src/lasr/authorization.py` - local scope enforcement fixed for explicit port zero handling.
- `tests/test_p7_runtime.py`, `tests/test_p6_p7_acceptance.py`, `tests/test_authorization.py`.
- `docs/benchmarks/live-smoke-lab-targets.md`, `docs/benchmarks/live-smoke.md`, `docs/benchmarks/p7-runtime.md`.

## Adversarial checks

| Question | Result | Evidence |
|---|---|---|
| Can task states skip legal transitions or lose checkpoints? | No | `validate_task_transition` / `TaskStateTracker` tests cover legal and illegal transitions and immutable checkpoint events. |
| Can with a budget exhausted a tool side effect happen before the stop? | No | Per-intent token, cost and time budgets and engagement/provider caps are enforced before worker side effects; acceptance tests assert zero side effects. |
| Are time/request budget labels misclassified as token exhaustion? | No | Scoped budget failures map to `budget_engagement` unless token-specific; regression tests cover the label fix. |
| Can a TaskDAG run an expensive low-value intent or miscalibrate cost? | No | Cost-aware ordering and skip tests cover raw priority, specialist weighting, historical cost and no-history cost scaling. |
| Can a write through the disposable path escape its workspace? | No | `validate_patch` containment and `DisposableWorkspace` tests cover path escape rejection and cleanup. |
| Can the capability registry bypass policy or leave a handler uncalled? | No | `CapabilityRegistry.invoke()` now dispatches `spec.handler(payload, call_context)`; single/team tests verify routing through the policy executor. |
| Can duplicate reads or searches return stale cache after mutations? | No | `read_file` cache invalidates after mutating tools; `search_trace` invalidates when event position changes; regression tests cover both. |
| Can prompt injection in tool output expand scope or flip policy? | No | Tool output is labelled as untrusted data and a `read_file` escape attempt is denied; `test_prompt_injection_in_tool_result_does_not_change_policy`. |
| Can a finding become verified without immutable evidence? | No | Independent verifier recomputes hashes and rejects tampered blobs; `test_tampered_evidence_blob_fails_independent_verification`. |
| Can resume replay a dangling tool call or lose unknown outcome? | No | Resume synthesizes `interrupted_unknown_outcome` without emitting a duplicate `hunt.tool_result`; acceptance test covers this. |
| Are report drafts redacted before explicit finalization? | No | Draft is unredacted and includes only proof-level 3+ verified findings; finalization applies redaction and verifies output hash. |

## Findings

### P7-I1 - Duplicate read and search caches could return stale data

**Severity:** High
**Status:** Resolved

`DuplicateActionCache` retained `read_file` and `search_trace` results for the whole run, even after writes or new events. Mutating tools now clear read cache entries and event-position changes invalidate trace-searches. Tests cover write, shell and event-position invalidation while preserving consecutive-search deduplication.

### P7-I2 - CapabilityRegistry handler was not dispatched

**Severity:** High
**Status:** Resolved

The registry exposed `CapabilitySpec.handler` but `invoke()` could return without calling it. Dispatch now calls `spec.handler(payload, call_context)` and tests verify the handler executes and single/team calls route through the policy gate.

### P7-I3 - Time and request budget exhaustion mislabeled as token budget

**Severity:** High
**Status:** Resolved

Scoped `seconds` and `requests` exhaustion mapped to `budget_tokens` in the team stop reason. Mapping now uses `budget_engagement`, with regression tests asserting the stop label and input reason.

### P7-I4 - TaskDAG cost calibration could skip affordable work

**Severity:** High
**Status:** Resolved

Raw LLM priority and declared cost lacked specialist and historical calibration; no-history declared costs could make a high-priority but cheap intent look unaffordable. Calibration now combines specialist weighting, role token history and `PriceTable`, and normalizes no-history expected value and declared cost consistently. Acceptance tests cover specialist, historical cost and no-history scaling.

### P7-I5 - Explicit port zero was treated as a default port

**Severity:** Medium
**Status:** Resolved

`authorization.py` used `parsed.port or default_port`, so `http://127.0.0.1:0` could resolve to port 80 or 443 and bypass the intended 1..65535 validation. Both origin normalization and URL authorization now distinguish `None` from explicit `0`; regression tests cover both paths.

### P7-I6 - Approval gates remain control-plane focused

**Severity:** Medium
**Status:** Accepted

`ask` and `block` approval modes, queueing and fail-closed timeout are implemented and acceptance-tested, but a complete operator UI and broader protection flows remain out of scope. Roadmap item is marked `[~]`.

### P7-I7 - Graph and frontier integration is partial

**Severity:** Medium
**Status:** Accepted

Planner/worker snapshots receive scoped/delta blackboard views, bounded CodeGraph and state-graph context blocks, and deterministic blind-spot frontier input. Partial tested-plus-untested frontiers remain planner judgment, so roadmap item stays `[~]`.

### P7-I8 - Crash-point recovery coverage is bounded

**Severity:** Medium
**Status:** Accepted

Event-store session resume is tested for single and team modes and dangling tool-call unknown outcomes, but crash points beyond recorded event-store boundaries remain open. Roadmap item stays `[~]`.

### P7-I9 - Live smoke is integration evidence only

**Severity:** Low
**Status:** Accepted

The local lab smoke runs verify wiring, policy routing, evidence binding and clean termination on loopback targets with one free shared model and bounded read-only goals. They are not a vulnerability-discovery score, cross-model comparison or Sec-ACE benchmark.

## Verification evidence

- `pytest -q tests/test_p7_runtime.py tests/test_p6_p7_acceptance.py`: **33 passed** in 7.54s.
- Acceptance coverage includes task state transitions, scoped budgets, disposable workspace and patch validation, approval allow/ask/block, cost-aware skip, duplicate invalidation, prompt-injection separation, tampered evidence, resume, report drafts and compaction dependency closure.
- `pytest -q tests/test_authorization.py`: passed after adding explicit port zero regression tests.
- `python3 -m lasr.release_gate`: PASS before adding the P7 release record; final metadata is recorded in `docs/reviews/p7-release.json` after successful CI.
- Full repository pytest, ruff, mypy and CI evidence are tracked in `docs/reviews/p7-release.json`.

## Limitations carried into the release record

- In-session review only; no independent external audit.
- Approval operator UI and some protection flows remain partial roadmap items.
- Full crash-point coverage beyond event-store boundaries is not claimed.
- Live smoke uses one free shared model, loopback targets and bounded read-only goals; no vulnerability discovery or Sec-ACE score is claimed.
