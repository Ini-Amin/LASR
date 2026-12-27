# Round 6 depth features design (WEB-6, threat model, signed bundles, tool RAG)

Date: 2026-12-27
Status: Proposed for approval
Base: `7dca5ea` (`origin/main`)

## Intent and why

Round 5 closed the audit findings and the highest-value clean-room borrowings.
Four items remain that are small enough to ship now without adding LLM tool
schema surface:

1. **WEB-6 (real redaction leak).** Free-text redaction still misses
   `secret_key=...`, `aws_secret_key=...`, and `passphrase=...`. `password=`
   and `api_key=` are covered; these three are not. Verified on `7dca5ea`:
   `redact_text_for_model("secret_key=abcdef123456")` returns the input
   unchanged.
2. **Threat model and test-object registry (Strix concept).** LASR derives a
   coverage matrix and a blind-spot frontier from the ledger, but has no
   deterministic STRIDE/threat view over the run's assets and no registry of
   "what objects were provisioned and what was tested against them".
3. **Signed policy/RoE bundle (ARTEX-Ultra concept).** `PolicyGate.load` and
   `RoE.load` accept unsigned JSON. An operator cannot tell whether a policy
   or RoE contract was modified after approval.
4. **Tool RAG (BaaRai concept).** Worker schemas are filtered per specialist
   only. With 39 builtin worker schemas (~35 KB), an intent still receives
   every tool in its specialist set. Optional BM25 re-ranking per intent can
   shrink that further once tool surface grows.

## Goals

- Close WEB-6 in `redaction._TEXT_PATTERNS` (quoted JSON-like, standalone
  assignment, and query-string forms) with tests.
- `lasr threat-model --db <db> [--run-id <run>] [--objects <json>] [--json]`
  projects a deterministic threat model and test-object registry from events
  only: no network, no LLM, no new tool schema.
- `lasr bundle sign` and `lasr bundle verify` produce and check a canonical
  JSON bundle containing a policy and/or RoE contract, signed with Ed25519
  when `cryptography` is installed and HMAC-SHA256 otherwise. Verification is
  fail-closed and requires a pinned key. `lasr hunt --policy-bundle <path>`
  verifies the bundle and loads the embedded policy/RoE.
- Tool RAG is opt-in (`--tool-rag` / `LASR_TOOL_RAG`, default off). When on,
  worker schemas are BM25-ranked against the intent text, capped at
  `--tool-rag-limit` (default 16), with write-back, `abstain`, and
  `execute_code` always retained. Selection is recorded as a `hunt.tool_rag`
  event.

## Non-goals

- No new LLM-facing tools (`get_threat_model`, `register_test_object`).
- No Docker/egress sandbox, no Cairn server, no Plumb app-server, no redcat
  case ledger.
- No change to the unsigned `--policy` / `--roe` paths.
- No change to the default tool schema set when `--tool-rag` is off.

## Constraints

- Pure Python, stdlib-only runtime dependency. `cryptography` is optional and
  imported lazily; Ed25519 signing/verification without it raises a clear
  error and the HMAC fallback remains available.
- Deterministic outputs: same ledger + same inputs produce identical JSON.
- Threat model reads only recorded events and an optional operator JSON file;
  it never contacts the network or executes content.
- Existing tests must keep passing, including `filter_tool_schemas` behavior
  and manifest config digest tests (new config fields go into
  `_MANIFEST_CONFIG_FIELDS` only if they affect run semantics; tool RAG does,
  so it is included).

## Approaches considered

1. **Module + CLI for threat model (chosen).** Reuse `coverage.analyze_hunt`
   asset/exploration graphs and `taxonomy.classify_test_class`. Keeps the
   LLM tool surface at 38/39 schemas.
2. **LLM tool `get_threat_model` + `register_test_object` (rejected).** Grows
   prompt budget and gate surface for every run; duplicates what the planner
   snapshot and frontier already provide.
3. **Bundle signing inside `PolicyGate.load`/`RoE.load` (rejected).** Changes
   the contract of existing loaders and breaks existing files. A separate
   `bundle` module plus `--policy-bundle` keeps unsigned files working.
4. **Tool RAG always-on (rejected).** A wrong ranking silently removes a tool
   a worker needs. Opt-in with mandatory retention set and an audit event is
   safer.

## Design decisions

### 1. WEB-6

Extend `src/lasr/redaction.py` `_TEXT_PATTERNS`:

- Quoted JSON-like field names: add `secret[_-]?key`, `aws[_-]?secret[_-]?key`,
  `passphrase`.
- Standalone assignment: add `secret[_-]?key`, `aws[_-]?secret[_-]?key`,
  `passphrase` to the existing assignment group.
- Query-string: add `secret[_-]?key`, `passphrase`.
- `is_sensitive_field_name` already returns true for these keys
  (`secret_key`, `aws_secret_key`, `passphrase`); no change there.

Tests in `tests/test_redaction_formats.py`: parametrized free-text and JSON
cases asserting the secret value is gone and `[REDACTED]` is present.

### 2. Threat model and test-object registry

New module `src/lasr/threat_model.py`.

Public API:

- `build_threat_model(store=None, run_id=None, *, events=None, objects=None, max_items=200) -> dict[str, Any]`
- `render_threat_model(report: dict[str, Any]) -> str`

`objects` is an optional list of operator-supplied test objects, each
`{"kind": "endpoint"|"account"|"identity"|"file"|"other", "id": str, ...}`.
Anything supplied this way is recorded with `provenance: "agent_reported"`.

Projection (events only):

- Scope and target from the latest `hunt.started` / `harness.run_created`
  event in the run.
- Assets from `coverage.analyze_hunt(...).asset_graph` (endpoints, parameters,
  files) and `frontier.build_frontier(...)` (identities, per-identity cells).
- Threat entries: for each (asset, test class) with a non-untested cell or an
  observed parameter, emit a threat entry with:
  - `asset`, `test_class`, `status`, `provenance`
  - `stride`: deterministic map from test class (table below)
  - `owasp`, `cwe`, `wstg` from `taxonomy.classify_test_class(test_class)`
- STRIDE mapping:

  | test_class | stride |
  |---|---|
  | recon | Information Disclosure |
  | info_disclosure | Information Disclosure |
  | auth | Spoofing |
  | access_control | Elevation of Privilege |
  | injection | Tampering |
  | xss | Tampering |
  | ssrf | Tampering |
  | misconfig | Tampering |
  | business_logic | Repudiation |
  | other | Denial of Service |

- `test_objects`: one entry per observed endpoint (with parameter names and
  identities exercised), per configured identity, per file, plus operator
  objects. Each carries `tested_classes`, `finding_count`, `provenance`
  (`machine_observed` when derived from tool events, `agent_reported` when
  from `objects` or harness `coverage_delta`).
- `gaps`: uncovered (asset, class) pairs from the matrix, capped at
  `max_items`, sorted deterministically (class priority then asset).
- Report shape:
  `{"schema_version": 1, "run_id": ..., "scope": [...], "counts": {...},
    "threats": [...], "test_objects": [...], "gaps": [...],
    "sources": {"events": n, "operator_objects": n}}`.

CLI: `lasr threat-model --db <db> --run-id <run> --objects <json> --json
--max-items <n>`. Text mode prints scope, counts, STRIDE summary, test-object
table, and top gaps. Exit code 0 even when gaps exist (informational);
exit 2 on unreadable DB/objects file.

### 3. Signed policy/RoE bundle

New module `src/lasr/bundles.py`.

Canonical JSON helper matches existing `_canonical` style:
`json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

Bundle document:

```json
{
  "schema_version": 1,
  "created_at": "2026-12-27T00:00:00+00:00",
  "meta": {"engagement_id": "...", "note": "..."},
  "payload": {"policy": {...} | null, "roe": {...} | null},
  "payload_sha256": "<sha256 of canonical payload>",
  "signature": {
    "algorithm": "ed25519" | "hmac-sha256",
    "key_id": "<first 16 hex of sha256 of key material>",
    "public_key": "<base64 raw 32-byte Ed25519 pubkey; ed25519 only>",
    "value": "<base64 signature | hex hmac>"
  }
}
```

Signed bytes: canonical JSON of the bundle without `signature`
(`{schema_version, created_at, meta, payload, payload_sha256}`).

API:

- `sign_bundle(payload, *, ed25519_private_key=None, hmac_key=None, meta=None) -> dict`
- `verify_bundle(bundle, *, ed25519_public_key=None, hmac_key=None) -> dict`
  returns `{"valid": bool, "algorithm": str, "key_id": str, "reasons": [str], "payload": {...}}`
- `load_bundle(path) -> dict` (JSON read, mode-600 not required for bundles)
- `sign_bundle_file(payload, path, ...)` and `write_bundle(bundle, path)` write
  atomically with mode 600.

Key handling:

- Ed25519: accept `cryptography` PEM bytes or raw 32-byte private/public key.
  `ed25519_private_key` may be a path to a PEM file or raw bytes; public key
  is derived from the private key and embedded in the bundle.
- HMAC: `hmac_key` is a `str`/`bytes` secret, never embedded.
- Verification requires a pinned key. `ed25519_public_key` may be a PEM path,
  raw bytes, or base64; HMAC requires the same secret. If neither is supplied,
  return `valid: false`, reason `missing_verification_key`. If the bundle
  embeds a public key that differs from the pinned key, reason
  `public_key_mismatch`.
- `verify_bundle` checks: schema version, `payload_sha256` matches canonical
  payload, signature verifies over the unsigned body, algorithm known.
- Ed25519 helpers raise `BundleError` with a clear message when `cryptography`
  is unavailable.

CLI:

- `lasr bundle sign --policy <json> --roe <json> --out <path> [--meta <json>]
  [--ed25519-key <pem>] [--hmac-key-env <ENV>] [--force]`
- `lasr bundle verify <path> [--ed25519-pubkey <pem|base64>]
  [--hmac-key-env <ENV>] [--json]` exits 1 when invalid.
- At least one of `--ed25519-key` / `--hmac-key-env` is required for signing.
- `lasr hunt --policy-bundle <path>`: `HuntConfig.policy_bundle_path`. Engine
  verification uses env `LASR_BUNDLE_ED25519_PUBKEY` (path to PEM or base64) or
  `LASR_BUNDLE_HMAC_KEY`; on failure the hunt raises `ValueError` before any
  tool call. Embedded `policy` and `roe` are validated by `PolicyGate`/`RoE`;
  invalid payloads fail closed. If the bundle contains neither policy nor RoE,
  fail closed.

### 4. Tool RAG opt-in

New function in `src/lasr/skills.py`:

- `rank_tool_schemas(schemas, query, *, limit=16, always=()) -> list[dict]`
  - Build `ContextItem` per schema with `content` = tool name + description +
    parameter names.
  - Score with `BM25Index.search(query)`; keep top `limit` by score, preserving
    original schema order in the result.
  - Always keep names in `always` plus `WRITE_BACK_TOOLS` and any schema not in
    `ALL_TOOL_NAMES` (custom adapters), regardless of score.
  - If `limit <= 0` or query is empty, return the input unchanged.
- `HuntConfig.tool_rag: bool | None = None` (`None` reads `LASR_TOOL_RAG`,
  default off) and `HuntConfig.tool_rag_limit: int = 16` (validated >= 1).
- Both fields added to `_MANIFEST_CONFIG_FIELDS`.
- CLI: `lasr hunt --tool-rag` (BooleanOptionalAction, default None) and
  `--tool-rag-limit` (default 16).
- `team_worker.py`: after `filter_tool_schemas`, if `config.tool_rag` and the
  intent text is non-empty, apply `rank_tool_schemas` with
  `always={"abstain", "execute_code"}`. Append `hunt.tool_rag` event with
  `run_id`, `intent_id`, `worker_id`, `query`, `kept`, `dropped`, `limit`.
- `team_worker.py` is the only worker path; single-mode uses all schemas and
  is unchanged.

## Risks and mitigations

- **Redaction false positives.** New patterns only match `key = value` or
  quoted field forms, same as existing patterns. Tests include benign text
  (`"secret_key_rotation": true` is quoted JSON with a value; the pattern
  redacts the value as expected for a credential field name). The key name
  itself is preserved.
- **Threat model misclassification.** STRIDE mapping is a fixed table and is
  documented as heuristic; OWASP/CWE come from the existing deterministic
  taxonomy mapper.
- **Bundle key misuse.** Verification fails closed when no pinned key is
  supplied; HMAC secret and private key never enter the bundle.
- **Tool RAG dropping needed tools.** Off by default; retention set covers
  write-back, abstain, execute_code, and custom adapters; selection recorded
  in the ledger.

## Files

- Modify: `src/lasr/redaction.py`, `src/lasr/skills.py`, `src/lasr/engine.py`,
  `src/lasr/team_worker.py`, `src/lasr/cli.py`, `README.md`,
  `docs/research/repo-scan/_license-reuse-matrix.md`
- Create: `src/lasr/threat_model.py`, `src/lasr/bundles.py`,
  `docs/audit-2026-12-26/PATCH_ROUND6.md`
- Tests: `tests/test_redaction_formats.py`, `tests/test_threat_model.py`,
  `tests/test_bundles.py`, `tests/test_tool_rag.py`

## What is left to the builder

Implementation order, test layout, and commit boundaries are set in the plan
(`docs/superpowers/plans/2026-12-27-round6-depth.md`). Exact wording of CLI
help text and README paragraphs is left to the builder, matching existing
style (no em dashes in new docs).
