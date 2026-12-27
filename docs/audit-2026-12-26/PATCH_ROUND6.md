# Round 6 — WEB-6, threat model, signed bundles, opt-in tool RAG

Date: 2026-12-27. Repository: `/home/amen/Downloads/opencodejb/LASR-security-audit`
(`/tmp/opencode/LASR` symlink), base `7dca5ea`.

Design: `docs/superpowers/specs/2026-12-27-round6-depth-design.md`.
Plan: `docs/superpowers/plans/2026-12-27-round6-depth.md`.

## 1. WEB-6 redaction gap (closed)

`src/lasr/redaction.py` `_TEXT_PATTERNS` now covers `secret_key`,
`aws_secret_key`, and `passphrase` in quoted JSON-like fields, standalone
assignments, and query strings. `is_sensitive_field_name` already recognized
these keys, so dict-key redaction was fine; free-text redaction was the leak.
Covered by parametrized cases in `tests/test_redaction_formats.py`.

## 2. Threat model and test-object registry

New `src/lasr/threat_model.py` and `lasr threat-model --db <db> --run-id <run>
[--objects <json>] [--json] [--max-items <n>]`:

- Deterministic projection over the event ledger (no network, no LLM, no new
  tool schemas). Reuses `coverage.analyze_hunt`, `frontier.build_frontier`,
  and `taxonomy.classify_test_class`.
- Fixed STRIDE mapping per test class, OWASP/CWE/WSTG identifiers, gap list,
  and test-object registry (endpoints with parameters and exercised
  identities, identities, files, plus operator-supplied objects).
- Provenance split: `machine_observed` for ledger-derived objects,
  `agent_reported` for operator objects and harness `coverage_delta` cells.
- Tests: `tests/test_threat_model.py` (5 tests, including hostile intent text
  and CLI text/JSON).

## 3. Signed policy/RoE bundles

New `src/lasr/bundles.py`, `lasr bundle sign|verify`, and `lasr hunt
--policy-bundle <path>`:

- Canonical JSON body with `payload_sha256`; Ed25519 signature when optional
  `cryptography` is installed, HMAC-SHA256 stdlib fallback otherwise.
- Verification is fail-closed: requires a pinned key
  (`LASR_BUNDLE_ED25519_PUBKEY` or `LASR_BUNDLE_HMAC_KEY`), rejects payload
  hash mismatch, embedded public key mismatch, bad schema, and invalid
  embedded policy/RoE contracts. Returns `payload: None` on any failure.
- `HuntEngine.__init__` verifies `--policy-bundle` before loading policy/RoE
  and before any tool call.
- `write_bundle` is atomic (temp file + link/replace, mode 600).
- Tests: `tests/test_bundles.py` (9 tests covering both algorithms, tampering,
  wrong/missing keys, CLI exit codes, and engine rejection).

## 4. Opt-in tool RAG

`skills.rank_tool_schemas` uses the existing `BM25Index` to rank worker tool
schemas against intent text. `HuntConfig.tool_rag` / `--tool-rag` /
`LASR_TOOL_RAG` default off; `--tool-rag-limit` defaults to 16. Write-back
tools, `abstain`, `execute_code`, and custom adapter tools are always kept;
no lexical match returns the full set unchanged. `team_worker.py` records
`hunt.tool_rag` with kept/dropped tool names. Both new config fields are in
`_MANIFEST_CONFIG_FIELDS`.

Tests: `tests/test_tool_rag.py` (4 tests covering ranking, mandatory
retention, fail-open behavior, env config, and the worker event).

## Verification

Focused runs: `tests/test_redaction_formats.py`, `tests/test_redaction.py`,
`tests/test_secret_hygiene.py`, `tests/test_threat_model.py`,
`tests/test_bundles.py`, `tests/test_tool_rag.py`, `tests/test_coverage.py`,
`tests/test_cli_coverage.py`, `tests/test_skills.py`,
`tests/test_observability.py`, `tests/test_sessions.py`, `tests/test_roe.py`,
`tests/test_policy_canary.py` all pass. Full 154-file suite (151 existing +
3 new test modules) passed in 6 batches; see
`~/.cache/lasr-audit/batches-r7-*.log`.

## Remaining design-level items (unchanged)

Docker egress allowlist proxy, Plumb conductor/app-server, Cairn server
protocol, redcat case ledger, coldgraph/tool RAG beyond this opt-in slice,
and signed policy bundle enforcement in external MCP harness hosts.
