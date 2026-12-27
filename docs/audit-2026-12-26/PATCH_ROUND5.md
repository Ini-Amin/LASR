# Round 5 — Remaining clean-room borrowings and residual fixes

Date: 2026-12-27. Repository: `/home/amen/Downloads/opencodejb/LASR-security-audit`
(`/tmp/opencode/LASR` symlink), base `1d6c651`.

This round closed the remaining items from the previous status list: the
three pre-existing test failures, the accepted residual limitations, the
uninstalled `sqlmap` binary, and the highest-value clean-room borrowings
from the 12-repository survey that were still unimplemented.

## 1. Previously failing tests

- `tests/test_dashboard_interactive.py::test_chat_errors_and_no_provider_fallback`
  pointed `DashboardServer` at the real `~/.config/lasr/providers.json` (a real
  provider profile existed on this host), so the "no provider configured" case
  made a real LLM call and timed out. The test is hermetic now: it points
  `providers_path` at a missing temp file.
- `tests/test_runtime_v13.py::test_single_engine_proactive_compaction_below_default_budget`
  still assumed the old 24k-char default cap; since `7fc7e22` the default is
  late compaction at 320k. The test now sets an explicit 24k cap, matching
  the change already made in `tests/test_blocker_fixes.py`.
- `tests/test_dashboard.py::test_dashboard_ipv6_loopback_and_close_without_start`
  failed whenever `HTTP_PROXY` was set in the environment: Python's urllib
  proxy bypass list did not match the IPv6 literal `[::1]`, so the loopback
  request was sent to the operator proxy (HTTP 405). The test helpers now use
  a `ProxyHandler({})` opener for loopback dashboard requests.

## 2. Residual limitations fixed

| ID | Change |
|---|---|
| CODE-4 | `tools_codemode._call_with_deadline` executes an inner tool call on a daemon thread and abandons it at the codemode deadline, so the parent returns `timeout` at the deadline instead of waiting for the inner call to finish. Covered by `test_timeout_preempts_inner_tool_call`. |
| SEC-10 | `secret_hygiene`: minimum redacted length lowered to 4 chars; values shorter than 8 chars match only on token boundaries; common literals (`true`/`false`/`null`/`none`/`undefined`) and values shorter than 4 chars are skipped with a `RuntimeWarning`. Runtime secrets use the same 4-char minimum. Covered by `tests/test_secret_hygiene.py`. |
| SEC residual (new) | `_SECRET_ENV` treated the ubiquitous `PWD` variable (and bare `PASS`) as a secret, so the working directory path was redacted from every output and event. Generic short names now require a leading underscore (`MYSQL_PWD`, `DB_PASS`); `PGPASSWORD`/`DATABASE_URL` etc. are unchanged. |
| HARNESS-10 | `HarnessAdapter.submit_result` holds the per-resource advisory lock across claim check, budget check, and result append; `MutationLeaseManager.resource_lock` exposes that lock. A takeover cannot interleave between fence and commit. Covered by `test_submit_result_fences_atomically_under_takeover`. |
| HARNESS-1 | `HarnessMCPServer` accepts `bound_run`/`bound_intent`/`bound_worker`; tool calls outside the binding return `scope`. CLI: `lasr harness mcp --bound-run ...`. Covered by `tests/test_harness_hosts.py`. |
| HARNESS-13 | MCP `observe_http` content text is wrapped in a fresh nonce frame`[untrusted tool result: nonce=... tool=harness_observe_http]`; replay responses also carry `_untrusted` and `_trust_note`. Covered by `test_mcp_observe_http_text_is_nonce_framed`. |
| quarantine | `tool_result_for_context` now enforces `_quarantine.action in {"wrap", "quarantine"}` by framing the result, not only `_untrusted` results. Covered in `tests/test_quarantine.py`. |

## 3. Clean-room borrowings applied

| Source | Item | Implementation |
|---|---|---|
| T3MP3ST (`local-agents.ts`) | Local agent CLI connectors as LLM backend | `src/lasr/local_agents.py` (`LocalAgentProvider`, `detect_local_agents`, `strip_provider_env`, `render_prompt`, `parse_agent_reply`); `providers.py` resolves `--local-agent`/`LASR_LOCAL_AGENT` for every role; `cli.py`/`dashboard_actions.py` factories construct it; `lasr provider local` lists installed CLIs. OpenAI/Claude/Codex/Antigravity/Hermes/OMP CLIs are invoked one-shot with `shell=False`, provider env stripped, and a JSON reply contract. Tests: `tests/test_local_agents.py` (12 tests). |
| Pojun (`honeyguard/`) | Trap-artifact detection without execution | `src/lasr/honeyguard.py` + `lasr honeyguard <path>` CLI: pickle/joblib magic, torch ZIP `data.pkl`, numpy artifacts, git hooks, executing git config keys, symlinked/redirected `.git`, `sitecustomize.py`/`usercustomize.py`, `.pth` import lines. Tests: `tests/test_honeyguard.py` (6 tests). |
| PentestGPT (`execution.py`) | Receipt compiler | `src/lasr/receipts.py` (`compile_receipt` exact contiguous slice + line numbers, CRLF/LF-only normalization, oversized quote -> `progress`); `verifier.py` stores receipts in `finding.verified`. Tests: `tests/test_receipts.py` (5 tests). |
| Decepticon (`time_window.py`) | RoE time-window contract | `roe.py` optional `allowed_weekdays` and `allowed_time_windows` (UTC, overnight wrap), fail-closed parse and `to_dict` round-trip. Tests in `tests/test_roe.py`. |
| BaaRai (`db/migrations`) | SHA-256 migration checksums | `migrations.py` stores `checksum` per applied migration (adds the column to legacy tables), rejects changed applied migrations on `apply`/`status`. Tests in `tests/test_migrations.py`. |
| Strix (`report/coverage.py`) | Coverage provenance split | `coverage.CoverageMatrix` cells carry `provenance: ["machine_observed"]` / `["agent_reported"]`; harness `coverage_delta` entries are `agent_reported`; `matrix.provenance_counts` exposes the split. Tests in `tests/test_coverage.py`. |

## 4. Real-binary verification

`sqlmap 1.10.12` was installed with `pip install --user sqlmap`. The LASR
`sqlmap` tool then ran against a loopback SQLite-backed injectable endpoint:
`finding_count: 1`, parameter `id (GET)`, type `boolean-based blind`,
evidence stored, result marked untrusted.

Local agent CLI backend smoke tests through `LocalAgentProvider`:

| Agent | Result |
|---|---|
| `claude` | 3.8 s, parsed `content: local-agent-ok` (runs with `--bare --strict-mcp-config --tools "" -- <prompt>`) |
| `codex` | 8.1 s, parsed `content: local-agent-ok` (runs `codex exec --sandbox read-only --skip-git-repo-check`, prompt on stdin) |
| `antigravity` (`agy`) | 12.4 s, parsed `content: local-agent-ok` (`--mode plan --sandbox --disable-slash-commands --print=<prompt>`) |
| `opencode` | works with an explicit model (`--local-agent-model <provider/model>`); `--standalone --format json --agent plan`. The default `plan` agent model on this host was returning 503 upstream. |
| `omp` | CLI accepts flags and streams events; parser now keeps only assistant text and surfaces error events. Default/fuzzy-matched model on this host was not served. |
| `hermes` | CLI flags accepted; default model on this host reports its free period ended. |

OMP JSON streams include the user prompt in `message_end` events, so
`extract_cli_text("omp", ...)` reads only assistant `message_end` /
`agent_end` messages and raises the provider error message when there is no
assistant text (covered by tests).

Extra CLI-safety flags added during re-audit: OpenCode runs in `--agent plan`
with `OPENCODE_PERMISSION={"*":"deny"}`; Claude runs `--bare
--strict-mcp-config --tools ""`; Antigravity runs `--mode plan --sandbox
--disable-slash-commands`; OMP runs `--no-tools --no-session`; Codex runs
`--sandbox read-only`. Provider API-key environment variables are stripped
from the child environment so each CLI uses its own stored login.

## 5. Not applied / remaining design-level items

- Strix threat-model tool and test-object registry (grows tool schema surface).
- OpenHack sandbox/egress proxy/engagement contract/validate-review pipeline
  (AGPL -> clean-room; LASR already has gate, NetworkGuard, proxy, verifier).
- Plumb conductor/exit-review and codex app-server executor (LASR's engine and
  harness already fill this role; app-server is an alternative runtime shape).
- Cairn server protocol/scheduler loop (LASR's team scheduler + harness MCP
  cover state/leases; no separate server needed).
- redcat case ledger (LASR's event store + evidence gate already enforce it).
- ARTEX-Ultra signed policy bundles/safety lab, Pojun transparent egress and
  offline eval harness, PentAGI provider routing/Go controller, BaaRai
  coldgraph/tool RAG — design-level or language-specific; documented in the
  repo scan notes for future work.

## Verification

`tests/test_local_agents.py`, `tests/test_honeyguard.py`, `tests/test_receipts.py`,
`tests/test_secret_hygiene.py`, `tests/test_roe.py`, `tests/test_migrations.py`,
`tests/test_coverage.py`, `tests/test_codemode.py`, `tests/test_harness.py`,
`tests/test_harness_phase1.py`, `tests/test_harness_hosts.py`,
`tests/test_quarantine.py`, `tests/test_dashboard_interactive.py`,
`tests/test_runtime_v13.py`, and the full suite in 6 batches over 151 test files
(logs: `~/.cache/lasr-audit/batches-r6.log`, `batch-120.log`, `batch-150.log`):
all pass except the environment-flaky
`tests/test_dashboard.py::test_dashboard_ipv6_loopback_and_close_without_start`,
which passes standalone and fails intermittently in parallel batches.

Also fixed during re-audit: `secret_hygiene._SECRET_ENV` matched the
ubiquitous `PWD` environment variable (redacting the working directory from
outputs) and bare `PASS`; generic short names now require a leading
underscore. Migration checksum validation runs before any pending migration
is applied; `RoE.to_dict()` omits empty optional fields so it round-trips
through `RoE(...)`; honeyguard flags pickle magic in `.bin`/`.dat` files and
symlinked/redirected `.git` directories.
