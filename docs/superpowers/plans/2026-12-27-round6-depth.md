# Round 6 depth implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close WEB-6 redaction and add deterministic threat model/test-object registry, signed policy/RoE bundles, and opt-in tool RAG.

**Architecture:** Three new stdlib-only modules (`threat_model.py`, `bundles.py`) plus a BM25 ranking helper in `skills.py`, wired into `HuntConfig`, `team_worker.py`, and `cli.py`. All projections read the existing event ledger; no new tool schemas when defaults are used.

**Tech Stack:** Python 3.11+, stdlib; optional `cryptography` for Ed25519 with HMAC-SHA256 fallback.

**Spec:** `docs/superpowers/specs/2026-12-27-round6-depth-design.md`

## Global Constraints

- Pure Python, stdlib-only runtime dependency; `cryptography` optional and imported lazily.
- Deterministic outputs; same ledger + inputs produce identical JSON.
- No new LLM tool schemas. Default tool schema set unchanged when `--tool-rag` is off.
- No em dashes in new docs. Commit messages must not name external reference repositories.
- Test command: `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy TMPDIR=/home/amen/.cache/lasr-audit/tmp PYTHONPATH=src python3 -m pytest -q -p no:cacheprovider <files>`

## Review Focus

- `secret_key=`, `aws_secret_key=`, `passphrase=` free text and JSON-like text leak credentials -> tests in Task 1 assert value removed and `[REDACTED]` present.
- Signed bundle with tampered payload or missing pinned key accepted -> Task 3 tests tamper and missing-key cases.
- Threat model contacting network or treating target text as instructions -> Task 2 uses only events and operator JSON; test passes hostile intent text.
- Tool RAG dropping write-back / custom adapter tools -> Task 4 test asserts mandatory retention.
- `HuntConfig` / manifest digest drift when new fields added -> Task 4 runs `tests/test_observability.py` and `tests/test_sessions.py`.

## Task 1: WEB-6 redaction patterns

**Files:**
- Modify: `src/lasr/redaction.py`
- Test: `tests/test_redaction_formats.py`

**Interfaces:**
- Produces: `redact_text_for_model`, `finalize_report_draft` redact `secret_key`, `aws_secret_key`, `passphrase`.

- [ ] **Step 1: Add failing parametrized cases** for `secret_key=abcdef123456`, `aws_secret_key=abcdef123456`, `passphrase=abcdef123456`, `"secret_key": "abcdef123456"`, `?secret_key=abcdef123456`.
- [ ] **Step 2: Run `tests/test_redaction_formats.py` and confirm failures.**
- [ ] **Step 3: Extend `_TEXT_PATTERNS`** (quoted field names, standalone assignment, query string) with `secret[_-]?key`, `aws[_-]?secret[_-]?key`, `passphrase`.
- [ ] **Step 4: Run `tests/test_redaction_formats.py`, `tests/test_redaction.py`, `tests/test_secret_hygiene.py` and confirm pass.**
- [ ] **Step 5: Commit.**

## Task 2: Threat model and test-object registry

**Files:**
- Create: `src/lasr/threat_model.py`
- Modify: `src/lasr/cli.py`
- Test: `tests/test_threat_model.py`

**Interfaces:**
- Consumes: `coverage.analyze_hunt`, `frontier.build_frontier`, `coverage.parse_tool_assets`, `taxonomy.classify_test_class`, `store.select_run_id`.
- Produces: `build_threat_model(store=None, run_id=None, *, events=None, objects=None, max_items=200) -> dict[str, Any]`, `render_threat_model(report) -> str`, CLI `lasr threat-model`.

- [ ] **Step 1: Write failing tests** for threat entries (STRIDE + OWASP/CWE), test-object provenance (`machine_observed` vs `agent_reported` from `objects`), gaps, empty ledger, hostile intent text, and CLI text/JSON.
- [ ] **Step 2: Run `tests/test_threat_model.py` and confirm failures.**
- [ ] **Step 3: Implement `src/lasr/threat_model.py`** with `STRIDE_BY_CLASS` table, `build_threat_model`, `render_threat_model`, bounded `max_items`, deterministic sorting.
- [ ] **Step 4: Add `lasr threat-model` parser and dispatch** (`--db`, `--run-id`, `--objects`, `--json`, `--max-items`).
- [ ] **Step 5: Run `tests/test_threat_model.py` plus `tests/test_coverage.py` and `tests/test_frontier.py` (if present).**
- [ ] **Step 6: Commit.**

## Task 3: Signed policy/RoE bundles

**Files:**
- Create: `src/lasr/bundles.py`
- Modify: `src/lasr/engine.py`, `src/lasr/cli.py`
- Test: `tests/test_bundles.py`

**Interfaces:**
- Consumes: `policy.PolicyGate`, `roe.RoE`.
- Produces: `sign_bundle`, `verify_bundle`, `load_bundle`, `write_bundle`, `BundleError`, CLI `lasr bundle sign|verify`, `HuntConfig.policy_bundle_path`.

- [ ] **Step 1: Write failing tests** for round-trip sign/verify (Ed25519 and HMAC), tamper detection, missing pinned key, wrong key, `public_key_mismatch`, payload hash mismatch, missing `cryptography` error path, invalid embedded policy/RoE, CLI sign/verify exit codes, and engine rejecting tampered `--policy-bundle`.
- [ ] **Step 2: Run `tests/test_bundles.py` and confirm failures.**
- [ ] **Step 3: Implement `src/lasr/bundles.py`** canonical signing/verification, key parsing (PEM or raw/base64), atomic mode-600 writes, fail-closed verification.
- [ ] **Step 4: Add `policy_bundle_path` to `HuntConfig`** and verify before loading `policy`/`roe` in `HuntEngine.__init__` using `LASR_BUNDLE_ED25519_PUBKEY` or `LASR_BUNDLE_HMAC_KEY`; add `lasr bundle` parser and dispatch plus `--policy-bundle` on `lasr hunt`.
- [ ] **Step 5: Run `tests/test_bundles.py`, `tests/test_roe.py`, `tests/test_policy_canary.py`, `tests/test_cli_coverage.py`.**
- [ ] **Step 6: Commit.**

## Task 4: Opt-in tool RAG

**Files:**
- Modify: `src/lasr/skills.py`, `src/lasr/engine.py`, `src/lasr/team_worker.py`, `src/lasr/cli.py`
- Test: `tests/test_tool_rag.py`

**Interfaces:**
- Consumes: `retrieval.BM25Index`, `models.ContextItem`, `skills.WRITE_BACK_TOOLS`, `skills.ALL_TOOL_NAMES`.
- Produces: `rank_tool_schemas(schemas, query, *, limit=16, always=()) -> list[dict[str, Any]]`, `HuntConfig.tool_rag`, `HuntConfig.tool_rag_limit`.

- [ ] **Step 1: Write failing tests** for BM25 ranking by intent, mandatory retention (`record_finding`, `add_note`, `abstain`, `execute_code`, custom adapters), empty query/limit<=0 pass-through, config env `LASR_TOOL_RAG` default off, and `hunt.tool_rag` event in worker path.
- [ ] **Step 2: Run `tests/test_tool_rag.py` and confirm failures.**
- [ ] **Step 3: Implement `rank_tool_schemas` in `src/lasr/skills.py`.**
- [ ] **Step 4: Add `tool_rag` / `tool_rag_limit` to `HuntConfig`** (env resolution + `_MANIFEST_CONFIG_FIELDS`), CLI flags `--tool-rag` / `--tool-rag-limit`, and wire into `team_worker.py` after `filter_tool_schemas` with `hunt.tool_rag` event.
- [ ] **Step 5: Run `tests/test_tool_rag.py`, `tests/test_skills.py`, `tests/test_observability.py`, `tests/test_sessions.py`, `tests/test_cli_coverage.py`.**
- [ ] **Step 6: Commit.**

## Task 5: Documentation and full verification

**Files:**
- Modify: `README.md`, `docs/research/repo-scan/_license-reuse-matrix.md`
- Create: `docs/audit-2026-12-26/PATCH_ROUND6.md`

- [ ] **Step 1: Document** `lasr threat-model`, `lasr bundle sign/verify`, `--policy-bundle`, `--tool-rag`/`LASR_TOOL_RAG`, and WEB-6 fix in README and `PATCH_ROUND6.md`; update license reuse matrix.
- [ ] **Step 2: Run full 151-file suite in batches** and confirm all green.
- [ ] **Step 3: Commit and push to `origin/main`; verify `git ls-remote origin main`.**
