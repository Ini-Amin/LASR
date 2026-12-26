# Round 4 — Clean-room borrowings applied to LASR

Date: 2026-12-26. Repository: `/home/amen/Downloads/opencodejb/LASR-security-audit`
(`/tmp/opencode/LASR` symlink), base `8ff13af`.

The repo survey (`docs/audit-2026-12-26/REPORT.md` plus the deep scans in
`repo-scan-deep/`) ranked 14 borrowable ideas across Strix, ARTEX family,
Cairn, redcat, Plumb, Decepticon, OpenHack, PentAGI, PentestGPT and T3MP3ST.
This round applies the two self-contained, highest-value ones as clean-room
implementations.

## 1. SARIF 2.1.0 export (from Strix's `strix/report/sarif.py` idea)

- New `src/lasr/sarif_export.py`:
  - `normalize_cwe(value)` -> `CWE-NNN` from dict/string/number.
  - `build_sarif(delivery, *, tool_version=None, include_held=False)` ->
    SARIF 2.1.0 document (`$schema` OASIS, `version` 2.1.0, one run).
  - `write_sarif(delivery, path, ...)` -> atomic temp-file write with mode 600.
- Rules are keyed on the finding's first CWE (`CWE-79` ...), falling back to
  `LASR-<finding id>`; `defaultConfiguration.level` and
  `properties.security-severity` are derived from the severity (critical 9.5,
  high 8.0, medium 5.5, low 2.0, info 0.0); rule tags include
  `external/cwe/cwe-<n>`.
- Each result: `ruleId`, `ruleIndex`, `level` (critical/high -> error, medium
  -> warning, low/info -> note), `message.text` (title, description,
  verification method, evidence quote), `logicalLocations` for the target URL
  (or finding url/endpoint/file_path), `partialFingerprints.lasrFindingId`,
  and `properties.lasr` with severity, status, proof level/label, evidence
  SHA-256, caller privilege, upstream/replay flags, OWASP, WSTG, CWE, intent
  id, held reason.
- CLI: `lasr delivery --db ... --run-id ... --sarif findings.sarif`
  (or `--sarif -` for stdout). Uses the finalized (redacted) delivery; refuses
  `--draft`.
- Tests: `tests/test_sarif_export.py` (5 tests: CWE normalization, document
  structure, held inclusion / fallback rule ids, atomic mode-600 write, real
  ledger via CLI + draft refusal + stdout mode).

## 2. External MCP client (from Strix's `strix/tools/mcp/{registry,session}.py` idea)

- New `src/lasr/mcp_client.py`:
  - `parse_mcp_servers_config(value)` — operator config JSON:
    `{"name": {"command": ["cmd", ...] | "cmd args", "env": {...}, "cwd": "..."}}`.
  - `StdioMCPClient` — stdlib newline-delimited JSON-RPC 2.0 over stdio:
    `initialize` handshake, `notifications/initialized`, `tools/list`,
    `tools/call`, per-request deadline via `select`, JSON-RPC error mapping,
    child process-group cleanup, size cap.
  - `load_servers_from_env()` — reads `LASR_MCP_SERVERS`.
  - `cmd_mcp_client(args)` — CLI `lasr mcp-client --server <name> [--tool
    <name> --args '{...}'] [--timeout N] [--servers-json JSON]`.
- New `src/lasr/tools_mcp.py` (`MCPToolsMixin`):
  - `mcp_list_tools({server, timeout?})` — lists tools, stores the listing
    as evidence, warns that descriptions are untrusted.
  - `mcp_call({server, tool, arguments?, timeout?})` — calls the tool, stores
    the raw result as evidence, returns bounded text/content and `is_error`.
  - Servers come only from `LASR_MCP_SERVERS` or `ToolExecutor.mcp_servers`;
    the model cannot define a server, command or env.
- Gate/policy wiring: `mcp_call` risk `high` (approval in ask/risk),
  `mcp_list_tools` low; both are in `UNTRUSTED_TOOLS`, `TOOL_SCHEMAS`,
  `CODEMODE_DIRECT_TOOL_NAMES`, and have codemode wrappers.
- Tests: `tests/test_mcp_client.py` (7 tests) with a fake stdio MCP server
  covering initialize/list/call, MCP `isError`, JSON-RPC method errors,
  missing command, config validation, executor tools + evidence + `_untrusted`,
  invalid config, approval block with risk high, CLI list/call, and listing
  tools from LASR's own `lasr harness mcp` server.

## Not applied this round (kept as recommendations)

- Threat model tool, test-object registry, coverage provenance split
  (Strix) — feature additions that would grow the tool schema surface.
- Local agent CLI provider ("use the model already authenticated in the
  harness") — the harness MCP mode already makes the host model the brain;
  a CLI-as-LLM provider cannot produce LASR's structured tool calls.
- Plumb kernel/exit-review/conductor, Decepticon RoE contract and prompt
  shield, OpenHack sandbox/egress/replay pipeline, PentestGPT receipt
  compiler, Cairn worker drivers, redcat ledger, ARTEX/Ultra/Pojun/PentAGI
  modules — mostly design-level or AGPL clean-room items listed in
  `REPORT.md`.

## Verification

`tests/test_sarif_export.py`, `tests/test_mcp_client.py`,
`tests/test_harness_hosts.py`, `tests/test_gate.py`,
`tests/test_policy_canary.py`, `tests/test_codemode.py`,
`tests/test_delivery.py`, `tests/test_harness*.py` pass; full suite in
batches logged in `batches-r5.log`.
