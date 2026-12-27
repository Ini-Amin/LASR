# Round 7 — remaining clean-room concepts and residual audit

Date: 2026-12-27. Base: `0c49e13` (`origin/main`).
Design: `docs/superpowers/specs/2026-12-27-round7-cleanroom-design.md`.

## Applied features (all clean-room, stdlib-only runtime)

| Concept source | Module / CLI | Behavior |
|---|---|---|
| redcat WAF profiling | `src/lasr/waf_profiling.py`, `tools_external.waf_evasion` | `classify_waf_response` returns `BLOCKED_BY_WAF` / `UNDETERMINED` with `safe: False` and `undetermined: True`; `probe_evasion` attaches `waf_profile` so a blocked baseline is never "not vulnerable" |
| Strix output_store | `src/lasr/output_store.py`, `engine.tool_result_for_context` | full redacted result written to mode-600 atomic spill file; model sees bounded head+tail with spill path and SHA-256; `load_spill` confined to spill dir |
| BaaRai coldgraph | `src/lasr/coldgraph.py`, `lasr coldgraph` | deterministic lossy event digest by cluster with `expand_refs` (seq + event hash); `--expand <ref>` returns bounded original events |
| OpenHack egress allowlist | `src/lasr/egress_proxy.py`, `lasr egress-proxy` | loopback-only HTTP/CONNECT proxy; exact + `*.suffix` allowlist plus `NetworkGuard.check` and pinned connect; emits `egress.decision`; default deny all |
| Pojun transparent egress | `src/lasr/transparent_egress.py`, `lasr transparent-egress` | offline nftables ruleset planner with pinned allow IPs, DNS allowlist, owner UID exclusion; `--apply`/`--rollback` require explicit root + `nft`; default plan-only |
| Strix LlmJudge | `src/lasr/llm_judge.py`, `--approval-judge` / `LASR_APPROVAL_JUDGE` | opt-in `ApprovalGate` approver; strict JSON `{"approve": bool, "reason": str}`, fails closed on provider error, tool call, or ambiguity; records `gate.llm_judge_decision` |

## Residual audit and fixes

| Finding | Fix |
|---|---|
| `coldgraph` read only `max_events + 1` ledger rows before filtering by `--run-id`, so a target run later in a big ledger could be missed | read full ledger before run filtering, then bound |
| `LLMJudgeApprover` events recorded empty `run_id` on fresh runs | pass actual engine `run_id` into `resolve_approval_approver` |
| `browser.py` created `cookies.sqlite`/`places.sqlite` with mode 0644 inside a 0700 profile (NET-5 residual) | `CamoufoxBackend._harden_profile_files()` chmods session DBs to 0600 after startup and on close |
| Previous audit LOW items (CODE-5/7/8, SCAN-11..16, SEC-11, HARNESS-8/12, STORE-6/7, NET-7, TOOLS-21, 4 functional bugs) | re-verified closed against current source; see `PATCH_ROUND5.md`/`PATCH_ROUND6.md` |

## Verification

- New tests: `test_waf_profiling.py`, `test_output_store.py`,
  `test_coldgraph.py`, `test_egress_proxy.py`,
  `test_transparent_egress.py`, `test_llm_judge.py`, plus
  `test_browser_network.py` profile-permission test.
- Full 160-file suite run in 6 batches: all pass.
- Adversarial probes on new modules: no fail-open path, no secret leak, no
  non-loopback bind, no DNS resolution in the transparent egress planner,
  no root operation without explicit `--apply`.
