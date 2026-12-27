# License and reuse matrix — scanned repos

Consolidated verification of the nine repos in this directory plus their
known external/vendored assets. Purpose: make the reuse boundary explicit
before any pattern or data enters Apache-2.0 LASR. This matrix records
license evidence, not legal advice; unverified assets stay pattern-only
until checked.

Verification basis: shallow depth-1 clones under
`/home/amen/Downloads/opencodejb/repo-scan-clones/` (read-only; no scanned
repo code executed), license files read at the scanned commit SHA
(2026-12-18), and per-repo notes in this directory.

## Repositories

| Repo | Commit | License evidence | Reuse status for LASR (Apache-2.0) |
|---|---|---|---|
| BaaRai/ARTEX | `9c5069c6` | AGPL-3.0 (`LICENSE`) | Clean-room reimplementation of patterns only. Do not paste Go/TS/docs/`SKILL.md` prose. |
| markmini1234/ARTEX-Ultra | `e71b3b3c` | AGPL-3.0 (`LICENSE`) | Clean-room reimplementation of patterns only. Do not paste code/docs/rules. |
| chu0119/Pojun | `6327c8cb` | AGPL-3.0 (`LICENSE`) | Clean-room reimplementation of patterns only. Do not paste Go code or prompt text. |
| oritera/Cairn | `8e7e0ea6` | AGPL-3.0 (`LICENSE`) | Clean-room reimplementation of patterns only. |
| aels/redcat | `d3008151` | MIT (`LICENSE`, integration glue and local skills); library is heterogeneous per `library/LICENSES.tsv` | Glue patterns usable with attribution; library entries only after per-entry license check. |
| Exploit-Garbage/Plumb | `ea792b4e` | Apache-2.0 (`LICENSE`) | Compatible with attribution; rewrite expert-pack prose instead of bulk-copying; resolve canonical tree before citing paths. |
| BitterSecurity/Decepticon | `ee8f895d` | Apache-2.0 (`LICENSE`) | Compatible with attribution; check `THIRD_PARTY_LICENSES.md` before reusing vendored corpus content. |
| GreyDGL/PentestGPT | `e8b1bb77` | MIT (`LICENSE.md`, Copyright (c) 2023 Grey_D) | Compatible with attribution; legacy prompts/vendored skills need separate checks below. |
| vxcontrol/pentagi | `bfe9bf15` | MIT (`LICENSE`, Copyright (c) 2025 PentAGI Development Team); `EULA.md` and `NOTICE` also present | Source code is MIT; EULA governs use of pre-built images/web UI. MIT prevails for source code per the EULA conflict clause. Pattern-only in LASR today. |

## Asset-level caveats and missing checks

| Asset | License/evidence | Rule / open check |
|---|---|---|
| BaaRai `knowledge/data/*` | Separate from AGPL: ATT&CK Terms of Use, WSTG CC-BY-SA-4.0 (shortened descriptions), CWE Terms of Use; `knowledge/NOTICE` + license texts | Keep attribution/license texts/digests; WSTG adaptations stay share-alike. Do not copy without adopting the notice. |
| BaaRai/Ultra dependency `github.com/Autumn-27/norma` | Not vendored in the clones; upstream license not verified | Verify upstream license before adding as a dependency. |
| Pojun `skills/*/kb-packs/*` | Per-manifest: most CC0-1.0; `hf-iot-thread` Apache-2.0 derived and `review_status: draft` | Check each manifest before reuse; keep `license`, `review_status`, `sources`, `sha256`. |
| Pojun `skills/src-hunting/references/*` | Repo AGPL-3.0 | Clean-room rewrite only; vendor bypass claims need per-engagement validation. |
| Ultra `detections/*` rules | Repo AGPL-3.0; rule content may derive from Sigma/Suricata conventions | Treat as reference only; verify rule-level provenance before reuse. |
| redcat `library/evasion/waf-bypass--waf-evasion/` | Upstream `razor-ai/openhunt`, AGPL-3.0 (`LICENSES.tsv`) | Schema/verdict rule only, independently rewritten; no document/table copying into Apache-2.0 files. |
| redcat `waf-profiling-bypass`, `waf-detection--wafw00f` | Upstream status `no-license-file` (`H-mmer/pentest-agents`, `wgpsec/AboutSecurity` per `LICENSES.tsv`) | No redistribution right without upstream permission; independent rewrite only. |
| redcat library overall | 113 upstream repos in `LICENSES.tsv`: 33 `no-license-file`, 9 `repository-error`, 3 AGPL-3.0, 1 PolyForm-Noncommercial-1.0, remainder permissive (sample verified for named WAF skills) | Ingestion filter: status `found` + permissive license, per document; record source commit from `LINKS.tsv`. |
| Decepticon vendored/referenced corpus | `THIRD_PARTY_LICENSES.md`: PayloadsAllTheThings submodule MIT; other referenced repos listed there | Do not treat repo-level Apache-2.0 as covering vendored corpus content. WAF profile schema is repo-authored; borrow as clean-room schema only. |
| PentestGPT vendored skills | `.agents/skills/*` copied from `mattpocock/skills`, pinned in `skills-lock.json`; no license file inside the clone's `.agents/skills` | Verify `mattpocock/skills` license before reusing any skill text; currently not used by LASR. |
| Plumb `plumb/` vs `backend/src/plumb/` | Both under Apache-2.0 (`LICENSE`) | Duplicate tree; confirm canonical source before citing line numbers or porting. |

## What LASR has actually adopted (clean-room)

- Canary ranked multi-hypothesis + advisory-only remediation metadata:
  concept from the Decepticon scan notes, independently implemented in
  `src/lasr/canary.py`. The copied upstream profile file and license notices
  have been removed; `canary.py` uses its own LASR vendor table.
- Optional TLS transport (`src/lasr/tls_fingerprint.py`, curl_cffi extra):
  ordered `tls_impersonate_candidates` per vendor are LASR's own advisory
  ordering, informed by the Decepticon profile-schema concept; no upstream
  profile tables or fingerprint values copied. curl_cffi itself is an
  external dependency (`fingerprint` extra), not vendored.
- WAF evidence reconciliation (`src/lasr/waf_reconcile.py`): verdict
  vocabulary (`corroborated`/`candidate`/`outside`/`unmatched`/
  `unresolved`) adapted clean-room from the BaaRai reconciliation model
  (AGPL-3.0 design concept); no upstream code copied.
- Skill playbook `preconditions`/`pitfalls` ("known misjudgments") slots:
  pack-anatomy concept from Plumb (Apache-2.0), independently implemented
  in `src/lasr/skills.py`; LASR prose is original.
- Raw HTTP capture: `http.exchange` evidence blobs and canary
  `raw_headers`/`raw_cookies` are LASR's own local evidence schema;
  redaction at report/export boundaries reuses LASR's existing
  `redaction.py` finalizers.
- API/TTDA/counterdeception concepts from earlier research,
  independently implemented in Python. Third-party reference copies and
  license files were removed from the current tree.
- Shell command pre-execution detector (`assess_honeypot_command` in
  `src/lasr/tools.py`, policy `ttda-slice-v3`) uses LASR's own rule set.
  High/critical patterns block the command before execution; medium
  patterns are audit-only.
- OWASP Top 10 2021 / CWE / WSTG taxonomy from LASR's own deterministic
  mapper (`src/lasr/taxonomy.py`), not copied from a scanned repo.
- Local agent CLI backend (`src/lasr/local_agents.py`): one-shot invocation
  of installed, authenticated agent CLIs (OpenCode, Claude Code, Codex,
  Antigravity, Hermes, OMP) as a text-completion source; concept from the
  T3MP3ST scan notes (AGPL-3.0), independently implemented in Python with
  LASR's own prompt/reply contract and safety flags; no upstream code copied.
- Trap-artifact scanner (`src/lasr/honeyguard.py`, `lasr honeyguard`):
  read-only detection of pickle/joblib/torch/numpy artifacts, git hooks,
  executing git config, startup hooks and `.pth` imports; concept from the
  Pojun honeyguard scan notes (AGPL-3.0), independently implemented; no Go
  code or documents copied.
- Evidence receipts (`src/lasr/receipts.py`): exact contiguous slice and
  line numbers for quoted evidence, CRLF/LF-only normalization, oversized
  quotes downgraded to `progress`; concept from PentestGPT (MIT) scan notes
  (`execution.py`), independently implemented.
- RoE optional weekday/time-window fields (`src/lasr/roe.py`): concept from
  the Decepticon time-window middleware scan notes (Apache-2.0), implemented
  in LASR's own fail-closed RoE parser.
- SQLite migration checksums (`src/lasr/migrations.py`): SHA-256 per applied
  migration; concept from the BaaRai migration scan notes (AGPL-3.0),
  independently implemented.
- Coverage provenance split (`src/lasr/coverage.py`): `agent_reported` vs
  `machine_observed` cell provenance; concept from the Strix coverage scan
  notes (Apache-2.0), independently implemented.
- Threat model and test-object registry (`src/lasr/threat_model.py`,
  `lasr threat-model`): deterministic STRIDE/OWASP/CWE projection from the
  event ledger plus operator-declared test objects; concept from the Strix
  threat-model/test-object scan notes (Apache-2.0), independently implemented.
- Signed policy/RoE bundles (`src/lasr/bundles.py`, `lasr bundle`): canonical
  Ed25519/HMAC-SHA256 signing and pinned-key verification; concept from the
  ARTEX-Ultra signed policy bundle scan notes (AGPL-3.0), clean-room rewrite
  with stdlib HMAC fallback and optional `cryptography`.
- Opt-in tool RAG (`skills.rank_tool_schemas`): BM25 re-ranking of worker tool
  schemas per intent with mandatory-tool retention; concept from the BaaRai
  tool RAG scan notes (AGPL-3.0), clean-room implementation reusing LASR's
  existing `BM25Index`.
- WAF profiling verdict (`src/lasr/waf_profiling.py`): `BLOCKED_BY_WAF` never
  treated as safe; concept from the redcat WAF profiling schema scan notes
  (MIT glue, upstream AGPL reference), independently implemented.
- Head+tail output spill (`src/lasr/output_store.py`): mode-600 atomic spill
  file with bounded head+tail model view; concept from the Strix output_store
  scan notes (Apache-2.0), independently implemented.
- Coldgraph digest (`src/lasr/coldgraph.py`): lossy event cluster digest with
  expandable seq/hash references; concept from the BaaRai coldgraph scan notes
  (AGPL-3.0), independently implemented.
- Egress allowlist proxy (`src/lasr/egress_proxy.py`): loopback HTTP/CONNECT
  proxy with pinned `NetworkGuard` connections and `egress.decision` events;
  concept from the OpenHack egress proxy scan notes (AGPL-3.0), clean-room.
- Transparent egress planner (`src/lasr/transparent_egress.py`): offline
  nftables ruleset generation with pinned allow IPs and explicit root-gated
  apply; concept from the Pojun transparent egress scan notes (AGPL-3.0),
  clean-room.
- LLM judge approver (`src/lasr/llm_judge.py`): opt-in fail-closed approval
  callable inside the existing deterministic gate; concept from the Strix
  ActionApprovalGuard/LlmJudge scan notes (Apache-2.0), independently
  implemented.

## Ingestion checklist for future work

1. Record repo URL, exact commit SHA, file path, and license evidence.
2. Filter out `no-license-file`, `repository-error`, and AGPL assets unless
   an explicit AGPL boundary or clean-room rewrite is chosen.
3. For Apache-2.0/MIT code or data actually copied: keep copyright/license
   text, add attribution in `NOTICE`/docs, and note modifications.
4. For CC-BY-SA (WSTG) data: preserve attribution and share-alike terms.
5. Keep target-controlled values out of license/provenance metadata; store
   only fixed evidence labels.
- Web3 contract audit pack (`src/lasr/data/packs/lasr-web3/`): original skill,
  playbook, expert, checklist, 8-entry knowledge pack, and SWC-to-CWE quick
  map authored for LASR (`LASR-Original`, `lasr-original-v1`); no upstream
  Web3 audit text or code copied.
- Versioned catalog metadata and `rules` item kind (`src/lasr/packs.py`,
  `lasr-specialists`, `lasr-rules`): per-item `version`, `stage`,
  `prerequisites`, `verification_contract`, and 4 deterministic rule items;
  catalog-structure concept only, with all content authored as LASR-Original.
