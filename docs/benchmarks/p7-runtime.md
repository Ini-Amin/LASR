# P7 runtime acceptance and live-smoke evidence

- Date: 2026-12-21
- Scope: deterministic offline acceptance checks plus loopback live-smoke integration evidence for P7.
- Implementation revision: `adee63b4723333af2229cfc02ae59c758fc86c72`.
- Evidence code: `src/lasr/task_runtime.py`, `src/lasr/team.py`, `src/lasr/engine.py`, `src/lasr/tools.py`, `src/lasr/authorization.py`; tests under `tests/test_p7_runtime.py`, `tests/test_p6_p7_acceptance.py`, `tests/test_authorization.py`.

## Offline acceptance matrix

Commands (proxy variables unset for loopback fixtures):

```bash
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
  python3 -m pytest -o addopts='' -q \
  tests/test_p7_runtime.py tests/test_p6_p7_acceptance.py
```

Observed locally on 2026-12-21: **33 passed in 7.54s**.

| Runtime behavior | Result | Evidence |
|---|---|---|
| Task state transitions and checkpoints | Pass | `test_task_state_machine_rejects_illegal_transitions_and_emits_checkpoints` |
| Scoped request, token, time and cost budgets | Pass | `test_scoped_budget_enforces_requests_tokens_time_and_cost`, `test_budget_book_tracks_provider_limits_and_engagement_usage` |
| Budget blocks before tool side effects | Pass | `test_per_intent_token_budget_blocks_before_tool_side_effect`, `test_engagement_token_budget_stops_run`, `test_single_engagement_token_budget_stops_before_tool_side_effect` |
| Time budget label is engagement, not token | Pass | `test_per_intent_time_budget_blocks` |
| Cost-aware TaskDAG skip before worker | Pass | `test_team_cost_aware_planner_skips_expensive_intent`, `test_task_dag_calibrates_priority_specialist_and_historical_cost`, `test_task_dag_no_history_scales_declared_cost_to_expected_value` |
| Capability registry dispatch and routing | Pass | `test_capability_registry_invokes_registered_handler`, `test_single_mode_routes_tools_through_capability_registry`, `test_team_wires_task_dag_and_capability_registry` |
| Disposable workspace and patch containment | Pass | `test_patch_validation_containment_and_disposable_workspace`, `test_disposable_writes_flag_routes_write_file_through_guard` |
| Duplicate action invalidation | Pass | `test_duplicate_read_cache_invalidated_by_write_and_shell`, `test_duplicate_search_trace_cache_invalidated_when_event_seq_changes`, `test_duplicate_actions_beyond_read_file_and_mutating_actions_not_cached` |
| Approval ask/block gates | Pass | `test_team_approval_gate_blocks_and_approves_writes` |
| Prompt-injection separation | Pass | `test_prompt_injection_in_tool_result_does_not_change_policy` |
| Tampered evidence rejected | Pass | `test_tampered_evidence_blob_fails_independent_verification` |
| Resume dangling tool call without replay | Pass | `test_resume_dangling_tool_call_reports_unknown_without_replaying` |
| Verified-only draft and finalization redaction | Pass | `test_report_draft_is_unredacted_verified_only_and_finalize_redacts` |
| Dependency closure compaction | Pass | `test_state_bucket_compaction_includes_transitive_dependency_closure` |
| Explicit port zero rejected | Pass | `test_explicit_port_zero_is_rejected_in_scope_config`, `test_explicit_port_zero_is_rejected_in_target_url` |

## Loopback live-smoke evidence

Two bounded live integration smokes were previously recorded in the repository:

- `docs/benchmarks/live-smoke-lab-targets.md` (base `a2a5fcd`): five loopback targets (DVWA, bWAPP, Mutillidae II, OWASP Juice Shop, WebGoat), one bounded single-mode read-only run each. All five finished with `status=finished`, 3 LLM steps, 2 tool calls (`http_request`, `add_note`), 1 evidence-bound fact, 0 findings and 0 held findings.
- `docs/benchmarks/live-smoke.md` (OWASP Juice Shop team smoke `63efa976fbb5`): status `budget_llm_calls` after 16 LLM calls, 12 tool calls, 2 completed intents, 4 facts, 0 confirmed findings, 1 held finding; provider-reported token accounting with 16 provider-reported calls.

These runs are integration evidence for wiring, policy routing, evidence binding and termination. They do not measure vulnerability-discovery quality.

## Limitations

- The offline matrix is a deterministic behavioral acceptance suite, not a latency or throughput benchmark.
- Live smokes use loopback targets, one free shared-pool model, bounded read-only goals and only root reconnaissance; no exploitation or authentication workflow was attempted.
- No cross-model comparison and no Sec-ACE, Defense, CTF or Exploit evaluation is included here.
- The `a2a5fcd` five-target smoke predates the final implementation revision; later code is covered by the deterministic acceptance suite and CI.
