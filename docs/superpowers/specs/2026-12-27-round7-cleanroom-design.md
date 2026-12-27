# Round 7 clean-room depth features design

Date: 2026-12-27
Status: Approved for implementation (operator directive)
Base: `0c49e13` (`origin/main`)

## Intent

Apply the remaining applicable concepts from the 11-repository comparison
scan, clean-room, without copying upstream code or prose:

1. WAF profiling verdict where `BLOCKED_BY_WAF` is never treated as safe
   (redcat concept).
2. Head+tail output spill for oversized tool results (Strix concept).
3. Coldgraph lossy digest with expandable references (BaaRai concept).
4. Sandbox/egress allowlist proxy (OpenHack concept).
5. Transparent egress planner/verifier (Pojun concept).
6. Opt-in LLM judge approver (Strix concept).

## Constraints

- Pure Python stdlib-only runtime; no new required dependency.
- Fail closed on any ambiguous input, provider error, or missing key.
- No new required LLM tool schemas; no change to default approval behavior.
- Existing 154-file suite must stay green.

## Design decisions

### 1. `src/lasr/waf_profiling.py`

`classify_waf_response(status, headers, body, *, vendor="") -> dict` returns
`{"blocked_by_waf": bool, "indicator": str, "verdict": "BLOCKED_BY_WAF" |
"UNDETERMINED", "safe": False, "reason": str}`. A 403/429/503 or known
challenge/captcha signature yields `BLOCKED_BY_WAF` with `safe: False` and
`verdict` explicitly stating the result is undetermined, never "not
vulnerable". Integrate into `waf_evasion_probe` and `frontier` WAF cells so
blocked probes cannot be interpreted as a clean bill of health.

### 2. `src/lasr/output_store.py`

`bound_text(text, *, head=2000, tail=1000)` and `bound_and_store(text,
spill_dir, *, key="")` write full redacted content to a mode-600 atomic spill
file named by SHA-256 prefix, returning `{"text": head + marker + tail,
"spill_path", "sha256", "total_chars", "truncated"}`. Wire into
`engine.tool_result_for_context(..., spill_dir=None)` and pass
`self.tools.workspace / "spill"` from `team_worker.py`. Default `spill_dir`
None keeps existing behavior.

### 3. `src/lasr/coldgraph.py`

`build_coldgraph(store, run_id, *, max_events=2000)` returns a compact lossy
digest plus `expand_refs` (event seq + sha256) and `expand_digest(store,
report, ref)` returns the bounded original events for one reference. CLI
`lasr coldgraph --db --run-id [--expand <ref>] [--json]`.

### 4. `src/lasr/egress_proxy.py`

`EgressAllowlist` from scope + explicit allow hosts, and `EgressProxy`
(loopback-only stdlib HTTP proxy supporting absolute-form GET/POST and HTTPS
CONNECT). Every request is checked against `NetworkGuard` and the allowlist
before `connect_pinned`; denied requests return 403 and emit `egress.decision`
events. CLI `lasr egress-proxy --db --allow host --port 0 [--run-id]`.

### 5. `src/lasr/transparent_egress.py`

`plan_transparent_egress(allow_hosts, proxy_port, *, uid, dns_servers)`
generates a reviewable nftables ruleset and DNS allowlist without executing
anything. `verify_transparent_egress` reads `nft list ruleset` read-only;
`apply_transparent_egress` requires explicit `--apply`, root, and `nft` on
PATH, uses argv lists only (no shell), and supports `--rollback`. Default is
plan-only.

### 6. `src/lasr/llm_judge.py`

`LLMJudgeApprover(provider, store=None)` implements the `ApprovalGate`
approver contract `(request_payload) -> bool`. It sends a bounded,
secret-redacted prompt asking for strict JSON
`{"approve": true|false, "reason": "..."}` and fails closed on provider
error, missing/invalid JSON, or non-boolean `approve`. Opt-in via
`HuntConfig.approval_judge` / `--approval-judge` / `LASR_APPROVAL_JUDGE=on`,
using the reviewer provider or local agent backend. The judge only answers
inside the existing `ApprovalGate` after RoE and policy checks; it cannot
expand authorization.

## Files

- Create: `waf_profiling.py`, `output_store.py`, `coldgraph.py`,
  `egress_proxy.py`, `transparent_egress.py`, `llm_judge.py`
- Modify: `tools_external.py`, `engine.py`, `team_worker.py`, `frontier.py`,
  `cli.py`, `README.md`, `_license-reuse-matrix.md`,
  `PATCH_ROUND7.md`
- Tests: one test module per new module plus focused regression runs.

## Audit after implementation

- Run full 154+ file suite in 6 batches.
- Re-check residual LOW items and adversarial probes on all new modules.
- Verify no new secret leaks, fail-open paths, or unbounded loops.
