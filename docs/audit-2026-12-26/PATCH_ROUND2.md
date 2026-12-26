# Round 2 — MCP restart, post-patch re-audit, host-harness compatibility

Date: 2026-12-26. Repository: `/home/amen/Downloads/opencodejb/LASR-security-audit`
(symlinked at `/tmp/opencode/LASR`), branch `security-audit-fixes` on top of
`7fc7e22`.

## 1. MCP restart

The OpenCode MCP server process that had loaded the pre-patch code
(`python3 -m lasr harness mcp --db /home/amen/.local/share/lasr/harness.db`,
started 11:48) was terminated and respawned by OpenCode from the latest code.
Verified on the respawned process:

- `create_run` without `coordinator_token` → `{"error": "coordinator_auth",
  "message": "coordinator_token is required for coordinator tools", "ok": false}`
- `create_run` / `add_intent` with the token from
  `/home/amen/.local/share/lasr/harness.db.coordinator_token` → `ok: true`
- `claim` returns a claim token; `record_finding` without token → `coordinator_auth`
- `initialize` result now includes `instructions` (host model guidance)
- `reopen` with token on a running intent → business conflict (auth accepted)

The MCP DB and its directory are mode 600 / 700.

## 2. Residual re-audit (fixes applied after the first patch round)

PoCs re-run against the patched code; all of the following are now blocked:

| ID | Residual before round 2 | Fix | Evidence after fix |
|---|---|---|---|
| SCAN-4 | `xss_ai.validate_template` accepted HTML-entity URLs and `eval(atob(...))` | HTML-unescape before URL/attr checks; `srcset`, `ping`, `manifest` attributes; reject `eval`, `atob`, `btoa`, `Function`, `setTimeout`, `setInterval`, `document.cookie/write`, bracket access on window/self/globalThis | accepted_by_client: 0; reasons `external_url`, `dynamic_code` |
| SCAN-5 | quadratic `<form...>(.*?)</form>` in `surface._parse_html` | linear scanner with precomputed `</form>` positions (bisect) | 300 000-byte body: 65.9 s → 0.13 s |
| SCAN-6 | quadratic `analyze_reflection`/`classify_context` | classify at most first 16 marker occurrences | 60 000-byte body: 8.4 s → 0.07 s |
| SCAN-7 | quadratic nearest-navigate search in `mine_routes_from_bundle` | sorted positions + bisect | 264 000-byte bundle: 5.2 s → 0.03 s |
| SCAN-8 | quadratic form regex in `xss_upload.find_delete_actions` | linear scanner + token-position bisect for rank | 240 000-byte body: 39.4 s → 0.002 s |
| SCAN-10 | quadratic `codegraph._owner_map` | heap sweep over symbol starts/ends | 8 000 symbols: O(lines×symbols) → 5 ms |
| SCAN-11 | `charset=idna` → uncaught `UnicodeError` | catch `(LookupError, UnicodeError)` | fetch returns 200, scan completes |
| SCAN-12 | `href="http://["` → uncaught `ValueError` in `urljoin` | `_safe_urljoin` at all target-derived join sites + redirect | scan completes |
| SCAN-13 | deep `ofType` → `RecursionError` | depth cap 16 in `parse_type_ref` | scan completes |
| SCAN-14 | WebSocket close → `WebSocketError` escapes lane | catch in `GraphQLSubscriptionClient.connect` and `GraphQLExtLane.run_subscription` | `lane.run returned normally` |
| SCAN-15 | deeply nested unary minus → `RecursionError` | expression length cap 200 + catch `RecursionError` | scan completes |
| SCAN-16 | raw terminal escapes in console output | `terminal_safe` in `xss_ux.summary_card`, `cmd_xss_scan`, `cmd_blind_check` | raw ESC False |
| NET-4 | IMAP OTP regex ReDoS | remove adjacent `\s*` ambiguity, collapse whitespace | 16 000-byte body: 4.2-8.4 s → 0.000 s; 25 messages 104 s → ~0 s |
| NET-6 | RecordingProxy self-recursion (unbounded threads) | `_is_self_target` rejects own listen address in HTTP + CONNECT | threads stay at 2 |
| HARNESS-7 | IPv6 scope `scheme://[addr]:port` lost brackets | bracket-preserving port formatting in `_parse_scope_entry` | conflicting IPv6 candidate rejected, port pins |
| HARNESS-12 | `max_rabbit_hole_calls` ignored codemode inner probes | cap check + counter inside `reserve_inner` (`nonlocal`) | lab hits `['/p0']` only (cap=1) |
| TOOLS-21 | `read_file`/`inspect_evidence` read whole file before cap | bounded `handle.read(cap + 1)` | 64 MB file read cap respected without full allocation |
| GATE-4 | `python3 -m http.server` not caught by network check | module argument check against `_PY_NETWORK_MODULES` | `shell_network_requires_http_request` |
| GATE-10 (race) | concurrent `policy.check` → approval → `policy.record` overran request caps | final `policy.check_and_record` is atomic under the policy lock | race probe: 1 allowed, 1 `policy_denied`, server requests 1 |
| functional | `citation_metrics` `UnboundLocalError` when `knowledge.source_fetched` carries `expected_sources` + `intent_id` | move `expected_by_intent` init before the event loop | `citation_metrics` returns keys |
| functional | `xss_scan.py:6196` `feed.urls` (KatanaFeed has `discovered`) | use `feed.discovered` | compiles and reports counts |
| functional | `python3 -m lasr.harness_mcp` had no `__main__` | add `--db` CLI entrypoint | `ping` returns `{}` |
| functional | lone surrogate in untrusted JSON aborted `EventStore.append` | encode with `replace` fallback in `_prepare_append_locked` | CODEMODE-7 surrogate case returns rejected cleanly |

## 2b. Full test suite after round 2

142 test files run in 5 batches (basetemp/tmp on /home because /tmp hit a tmpfs quota during the audit):
only the 3 pre-existing failures that also fail on unpatched `7fc7e22` remain:

- `tests/test_dashboard.py::test_dashboard_ipv6_loopback_and_close_without_start`
- `tests/test_dashboard_interactive.py::test_chat_errors_and_no_provider_fallback`
- `tests/test_runtime_v13.py::test_single_engine_proactive_compaction_below_default_budget`

All other files pass, including the new `tests/test_harness_hosts.py`.
MCP server restarted once more afterwards and re-verified:
`create_run` without token → `coordinator_auth`; with token → `ok: true`.

## 3. Accepted residual limitations

- **CODE-4 (medium)**: an inner codemode tool call is not preempted mid-call; when
  it returns after the deadline, the parent still reports `status: timeout` but the
  wall time can exceed `timeout`. The parent now refuses new inner calls after the
  deadline and the final RPC write is deadline-aware.
- **SEC-10 (low)**: env secrets shorter than 8 chars and runtime secrets shorter
  than 6 chars are not redacted (cutoff kept to avoid masking common literals such
  as `true`); document before changing.
- **HARNESS-1 / HARNESS-2 / HARNESS-4 / HARNESS-10**: coordinator token and
  allowed-scope env are enforced at the MCP boundary; same-OS-user workers can still
  read the token file. Fencing remains cooperative (re-checked immediately before
  append). Per-worker cryptographic identity is not implemented.
- **HARNESS-13**: harness `observe_http` responses now carry `_untrusted: true`
  and `_trust_note`; MCP content is not nonce-framed (hosts display raw JSON).
- **codegraph PoC**: end-to-end `index_repository` time for a 200 KB repo with 4 000
  events is now dominated by pre-existing `secret_values()` env iteration per event
  (~24 s), not `_owner_map`; `_owner_map` itself is 5 ms for 8 000 symbols.

## 4. Harness-agnostic host support + host model

Design: the MCP host agent and its model are the brain; `lasr harness mcp`
needs no LASR LLM key or network. Implemented:

- `initialize` returns `instructions` and echoes `protocolVersion`;
  `resources/list`, `resources/templates/list`, `prompts/list` return empty
  collections; `logging/setLevel` returns `{}`; notifications ignored.
- New packs:
  - `claude_code/` (`.mcp.json`, `agents/lasr-hunter.md`, `commands/lasr-*.md`)
  - `antigravity/` (`mcp_config.json`, `AGENTS.md`, `skills/lasr-hunter/SKILL.md`)
  - `opencode/` updated with coordinator token and allowed scopes
- `docs/harness.md` gained a "Hosts" section with per-host config paths.
- `tests/test_harness_hosts.py` covers pack shape, per-host handshakes
  (`2024-11-05`, `2025-03-26`, `2025-06-18`), coordinator token, allowed
  scopes, and running the stdio server with all `LASR_LLM_*` env removed.
- Local registration performed: OpenCode (`~/.config/opencode/opencode.json`),
  Claude Code user scope (`~/.claude.json`, `claude mcp list` → `lasr ...
  ✔ Connected`), Antigravity (`~/.gemini/config/mcp_config.json`, `agy mcp
  list` → `lasr stdio enabled`). Agent/command/skill files installed:
  - `~/.config/opencode/agent/lasr-hunter.md`, `~/.config/opencode/command/{hunt,xss,status}.md`
  - `~/.claude/agents/lasr-hunter.md`, `~/.claude/commands/lasr-{hunt,xss,status}.md`
  - `~/.agents/skills/lasr-hunter/SKILL.md`
