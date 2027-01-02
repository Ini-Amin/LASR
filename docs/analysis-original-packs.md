# Original LASR packs: actual behavior, measured contents, and improvement priorities

## Scope and reproducibility

This is a source/retrieval audit, not a security-framework benchmark. The baseline is **commit `648ec81bd312207a023cb635eeed7f11efd7c65a`**, exported to a read-only analysis snapshot because the shared checkout has concurrent work. The five original manifests in that checkout still have the same item definitions as the committed baseline. No existing source file was modified; this document is the only repository output. V13 comparisons are explicitly observations of uncommitted files, not part of that commit.

Measured originals are under `src/lasr/data/packs/{plumb,pojun,redcat,artex,decepticon}`. Runtime findings follow [packs.py](src/lasr/packs.py), [skills.py](src/lasr/skills.py#L42C1), [tools_base.py](src/lasr/tools_base.py#L431C1), and the prompt call sites in `engine.py`, `team_planner.py`, and `team_worker.py`. Repository searches below mean static searches over the frozen `src/lasr/**/*.py`; they are not proof that no other product can open these files.

### Counts and hash verification

`PackLibrary.load` verifies all files, and its `verify()` result on the frozen **whole committed bundle** was `ok=True`, **13 packs, 1,015 items, 10,669,040 bytes**. The following is the requested five-pack subset. `inventory_sha256` is the SHA-256 of the concatenated item-level SHA-256 hex strings in manifest order; it is a reproducible aggregate, **not a signed or signed-off bundle identity**.

| Pack | Items in manifest = regular files | Bytes from disk | Non-byte-identical hashes | YAML frontmatter | Aggregate `inventory_sha256` |
|---|---:|---:|---:|---:|---|
| plumb | 124 | 150,084 | 124 / 124 | 0 / 123 Markdown | `480a6f99b444975080aae967bccb88030155dabdef8ffad8cc580e8c799c578e` |
| pojun | 11 | 28,178 | 11 / 11 | N/A (JSON) | `70d84bd816f76f384294a49e8569045927d25b5a525ab7b7da4e694a8d73258c` |
| redcat | 45 | 101,760 | 45 / 45 | 0 / 45 Markdown | `37a14a0b38eb6b420699417fe11875edf78f7b9569f4dcf1cce4cd611d4ab936` |
| artex | 4 | 9,412 | 4 / 4 | N/A (JSON) | `722ba2cdc6b926dfce94be87aaacf2d2500f5b819b567f6235a36539cb07f8f7` |
| decepticon | 48 | 77,475 | 48 / 48 | 0 / 48 Markdown | `45f5604ba60b1f5a5aaba098e9b6f15e4d46ea3273d102eb0d12d5a690a36e86` |
| **Total** | **232** | **366,909** | **232 distinct SHA-256 values** | **0 / 216 Markdown** | — |

Every item byte count and SHA-256 matched the corresponding raw file. There were neither missing nor duplicate-content files within this subset. All 232 items have `prerequisites = ["written authorization", "approved scope"]`, but `PackLibrary.read` merely returns those strings; it does not evaluate them or gate a later tool call. The capability filter only excludes `license`, `notice`, and `metadata` from search.

Anchor checks are included for independent reproduction; all other paths and hashes are cross-checked with the same census:

| Path | Bytes | SHA-256 |
|---|---:|---|
| `plumb/playbooks/ssrf-cloud-metadata.md` | 2,344 | `705c72cd8dc9a798c31b430644b435e7d06bc2fb1bde967f9679da30b7ae0e85` |
| `pojun/kb-packs/kb-web-api/entries.json` | 2,440 | `fb35e25ea9c54ff62531de08ba499d6ad29c8cbb5b1ff8a109bd6053040d067b` |
| `artex/data/attack.json` | 3,126 | `8e6157184b021bbb205fe3eb7d3fa0f694bb3337363407122a1cddc65482a6ee` |
| `artex/data/cwe.json` | 3,070 | `226c9464891b22c6de379293b92ef5e52adaa48bfefa97cfaf732fc59d825d59` |
| `artex/data/sources.json` | 1,039 | `7af6a47be8f34db1c5dc7d2b60fccc2bbd9b5e6dc4eca02bb062725adc642914` |
| `artex/data/wstg.json` | 2,177 | `6b42211ca5a854ac0dcaed98ebd52a17824fc3c11793ad66c14b9de6eff7d5fc` |

The [pack README](src/lasr/data/packs/README.md) describes nine original logical packs but no per-pack README or license file exists in these five directories. The design record explicitly says original `plumb` was subsequently expanded by 20 playbooks from 104 to 124 items; this explains the otherwise stale 104-item historical annotation. See [2026-12-19-bundled-offline-packs.md](docs/superpowers/plans/2026-12-19-bundled-offline-packs.md#L313C1).

## Current retrieval: what is and is not connected

1. `lasr packs` creates `PackLibrary.load()` in `cli.py`. Its `search` returns manifest IDs, scores, and snippets. Its `read` fetches only the addressed file, with either a bounded character slice or up to three query-selected chunks. At commit the loader's maximum is 20,000 characters while the `read_pack` tool schema caps calls at 4,000.
2. The offline `search_packs` and `read_pack` tools in `tools_base.py` expose the same library. `default_prompt_block()` supplies only a small **catalog of pack summaries** to the engine, planner, and worker. It is not item retrieval, a knowledge graph, or an executor.
3. For more than 20 items, `packs.py` attempts a disk-backed SQLite FTS5 index; it otherwise uses, or falls back to, its bounded in-memory token/phrase/IDF/synonym scoring. The `read()` response has `content`, `chunks`, metadata and hashes, **not `references`, `next_items`, `taxonomies`, or a route result**. All probes below used the pure in-memory fallback against the frozen commit, avoiding persistent index side effects.
4. `SkillLibrary` is a separate registry. Its default discovery is `$LASR_SKILLS_DIR` or `~/.config/lasr/skills` (`skills.py:42-47`), not the pack directory. No pack-specific original-content loader was found in `src/lasr/**/*.py` beyond manifest-backed pack retrieval and string examples/schema text.
5. A manual `SkillLibrary().load_directory()` probe demonstrates what happens if an operator points the optional loader at these trees: **each 48-file Decepticon tree and each 45-file redcat tree produces only one custom key, `skill`; 47 or 44 earlier files are overwritten respectively**. The fallback name is `path.stem` (`SKILL`), because none of the 93 files has a `name` frontmatter field. The retained Decepticon title was `Web Surface Reconnaissance`; redcat's was `Shellcode Analysis`. Loading Plumb wholesale is also not a supported adapter: its `roster.json` is metadata, not a `Skill` JSON object with steps.
6. Excluding the intended generic pack descriptions in `tools_base.py` and `harness_mcp.py`, repository searches for `decepticon`, `kb-web-api`, `redcat/library`, `artex/data`, or `plumb/experts` found **no direct structured runtime consumer**. This absence includes the roster, Pojun entries, and ARTEX JSON maps.

Search is nevertheless functional. For example, `SSRF cloud metadata` inside Plumb ranks `plumb/playbooks/ssrf-cloud-metadata.md` first (251.98), followed by `plumb/experts/vuln_ssrf/AGENTS.md` (22.76). `T1190` inside ARTEX returns `artex/data/attack.json` only. That result illustrates the missing typed join to other content; it does not mean the file is unreadable.

## Per-pack findings and two ranked improvements

### 1. Plumb — offensive audit expert/check/playbook library

**Purpose and mechanism.** [common/overview.md](src/lasr/data/packs/plumb/common/overview.md) describes scope, evidence, deterministic verification and bounded effect, and accurately says: “Each specialist note is a decision aid, not an autonomous exploit engine.” Coverage metadata explicitly sets `c2=false`, `soc=false`, `dfir=false`, `offensive_audit=true`.

The 124 files are 51 expert main files, 51 expert `checks.md` files, one `common/overview.md`, 20 playbooks, and `experts/roster.json`. The physical layout has no `SKILL.md` and no frontmatter. A representative [SSRF checklist](src/lasr/data/packs/plumb/experts/vuln_ssrf/checks.md) says:

> Use tokenized, unique `http-request{:url}` callbacks on retry paths; carry the token into the evidence record.

The adjacent agent note says: “Record exact request, callback log, and observable effect.” `plumb/playbooks/ssrf-cloud-metadata.md` states its verification evidence as:

> “Callback hit log or metadata response body quoted in full.”

The good SQL retrieval result is `sqli-orm-quick.md`, not an execution of the vulnerability-specific expert group. A sequence such as Cloud SSRF → `cloud_metadata_auditor` can be proposed from the actual AGENTS prose and roster, but **LASR currently does not read or automatically execute that routing relationship**.

**Weak spots and overlap.**
- Author, checklist, and playbook form three independent copies of similar topic coverage: 102 expert-side files plus 20 playbooks. Shared mission/evidence wording recurs across expert main files; it is not expanded into different parameterized test cases or linked validation results.
- SSRF appears in `vuln_ssrf/{AGENTS.md,checks.md}`, `ssrf-cloud-metadata.md`, **Decepticon** `skills/standard/analyst/ssrf/SKILL.md`, and V13's short `skills/standard/web-ssrf/SKILL.md` plus `playbooks/ssrf-obfuscation.md`. No canonical ID or relationship differentiates coordinator, checklist, procedure, and observed example.
- The manifest's generic `guided`/`advanced` stages and prerequisites do not implement the expert selection taught in the prose. More unstructured web/API pages therefore increase candidates without making the existing roster operational.

**Improvements, high to low.**
1. **P0 — Add one canonical expert adapter and route ID, rather than more expert documents.** Implement a `src/lasr/packs.py` adapter that reads the roster and resolves one expert to its AGENTS/checklist/playbook IDs. Build `Skill` objects with stable keys such as `plumb.vuln_ssrf`; retain the pack file as the immutable original and keep runtime routing separate from untrusted text. Add tests that a named expert returns its checks and playbook, without executing either; validate every roster reference and turn missing references into explicit manifest validation errors rather than silently degrading to whole-corpus search.
2. **P1 — Normalize shared preconditions and concrete verification assertions once.** Put common methodology into a relation to `common/overview.md`; generate structured preconditions, negative-control requirements, and evidence fields for each expert using `taxonomy.py`/the specialist adapters. Preserve current hashes in a migration report and test equivalence before retiring duplicate prose. V13 `web-ssrf` should reference the canonical procedure and retain only its distinct bounded variant examples and source observations.

**Licensing/provenance.** The manifest says `LASR-Original`, origin `LASR contributors`, with empty license/notice arrays. This is consistent with the pack README's original-content statement, not with the claims about these files being literal upstream copies. Historical research names Exploit-Garbage/Plumb `ea792b4e…` and calls for independent rewriting. Manifest `source_url` now points at `Ini-Amin/LASR`, not that upstream; local originality review is recorded in documentation, but there is no per-file authoring/diff attestation. Do not infer that the upstream Apache license files can simply be dropped if copied prose were found later.

### 2. Pojun — eleven small domain knowledge arrays, not a KB router

**Purpose and mechanism.** The eleven domains are `ad-windows`, `web-api`, `cloud-k8s`, `mobile-miniapp`, `supply-chain`, `ai-llm`, `business-fraud`, `java-middleware`, `cn-oa`, `overseas-gambling`, and `evidence-opsec`. Each `kb-packs/<domain>/entries.json` contains exactly **three** objects, for **33 total entries**. The actual object fields are `title`, `description`, `detail`, `checks`, and `tags`.

In particular, [kb-web-api/entries.json](src/lasr/data/packs/pojun/kb-packs/kb-web-api/entries.json) is a top-level JSON **array**, beginning:

> `"title": "Object-level authorization and mass assignment"`

Its checks include swapping object identifiers across users and testing writable privileged fields. Searching `RAG poisoning` returns `kb-ai-llm/entries.json`; no entry-level ID is resolved and no selected object is returned by index.

**Weak spots and overlap.**
- These files have no stable per-entry IDs, schema version, review status, source URL, citations, update date, or per-entry prerequisites. The tags `web` / `api` / `authorization` / `idor` are searchable text, not a mapping to the Plumb IDOR/BOLA items or ARTEX `CWE-862`.
- Three entries per domain are broad summaries, not an ingestion of a functioning upstream KB runtime. The absence of module source, review manifest, and evidence dates makes the historical clean-room provenance review particularly important.
- V13 repeats GraphQL/IDOR/CSRF/business logic at file-level granularity. Each added file competes on tokens with this whole-file Pojun blob; it cannot join just the relevant one of the three entries.

**Improvements, high to low.**
1. **P0 — Make the 33 entries addressable typed knowledge, with a missing-data contract.** Generate deterministic IDs from domain plus slug, e.g. `pojun.kb-web-api.object-authorization`; return one relevant entry and its neighbors from `search_packs`/`read_pack`. Extend the manifest schema with relations to canonical Plumb/ARTEX records and explicitly nullable provenance fields. Do not invent `taxonomies`, `sources`, or `review_status`: current files do not contain them and there is no graph traversal today.
2. **P1 — Add bounded claim/provenance review rather than bulk expansion.** For each entry, retain concise claims, checks, scope, review evidence and dates in a generated index under `src/lasr/data/packs/pojun/`. Add tests for 33 unique IDs, valid relations and checked JSON shape. Deduplicate V13 GraphQL/object-authorization examples to an evidence relation instead of another generic narrative.

**Licensing/provenance.** The historical repository scan describes Pojun repository prose/code as AGPL-3.0, selected knowledge packs as mostly CC0 at upstream `6327c8cb…`, and a draft IoT item to exclude. The current 11 files are LASR-original replacements and lack per-file upstream source records. That is not evidence of a violation, but it prevents independently reproducing a clean-room per-entry comparison. Domain names such as gambling need their own source/ethics/authorization review; the manifest's generic offensive-audit coverage label is not a source citation.

### 3. redcat — 45 C2/SOC/DFIR prose playbooks

**Purpose and mechanism.** Redcat contains only flat Markdown under `library/{ad-attacks,cloud-attacks,c2,cloud-security,detection,exfiltration,evasion,incident-response,methodology,scanning,threat-intel,vulnerability-management,weaponization}`. These are named `SKILL.md` in the upstream-like directory tree, but none has frontmatter or bundled executable supporting files.

[alert-triage--SKILL/SKILL.md](src/lasr/data/packs/redcat/library/methodology/alert-triage--SKILL/SKILL.md) says:

> “Normalize each alert: rule name, sensor, timestamp, host, identity, and raw event reference.”

[memory-forensics--analyzing-memory-images/SKILL.md](src/lasr/data/packs/redcat/library/methodology/memory-forensics--analyzing-memory-images/SKILL.md) includes:

> `vol.py -f image.raw windows.pslist`

All 45 documents share exactly the same section sequence: `Purpose`, `When to use`, `Workflow`, `Signals and validation`, `Pitfalls`, `Output contract`. Length ranges from 2,018 to 2,584 characters. As reference retrieval this is coherent and compact; as an installed `SkillLibrary`, the 45 same-named files collapse to one custom entry as proved above.

**Weak spots and overlap.**
- There are concrete commands but no linked tool availability, parameter types, input validation, executable wrapper, or result schema. A broad command-and-control library can rank first against a purely defensive triage query; there is no role/graph gate in the file structure itself.
- The 45-item current selection is a clean-room replacement, not the historical plan's 87 upstream selections. Current filenames can therefore look like unchanged upstream files even though `docs/superpowers/plans/2026-12-19-bundled-offline-packs.md:313-328` records replacement.
- Redcat overlaps Decepticon most strongly. Measured bag-of-words cosine over lowercased `[a-z0-9_]+` tokens is **0.7392** for C2 framework selection, **0.7248** for memory forensics, and **0.6205** for alert triage. This is a lexical-duplication diagnostic only, with shared boilerplate included, not a quality or framework metric. All corresponding SHA-256 values differ. In SSRF/red-team queries the much larger external corpora and V13 additions can crowd out this small selection further.

**Improvements, high to low.**
1. **P0 — Merge duplicate Decepticon/redcat procedures into canonical records with separately named variants.** Add a manually curated canonical mapping, covering the three examples above before a corpus-wide decision. Keep original files and verify their hashes; use a read-side alias index, then migrate callers before retiring duplicate aliases. A `memory-forensics` route should expose both the chain-of-custody procedure and the Volatility-specific preconditions as one record, not two competing full playbooks.
2. **P1 — Parse the six real sections into retrieval and output contracts.** Extend `PackLibrary` or a specialist adapter with `when_to_use`, `validation_signals`, `pitfalls`, and `output_contract`, preserving the complete raw text. Typed tool references should be optional capabilities resolved through existing tool policy, never auto-run because redcat lists a command. Test defensive queries for appropriate filters and ensure the selected answer includes required evidence fields, not just relevant words.

**Licensing/provenance.** Redcat's upstream integration is MIT but its historical technique library is heterogeneous. The research matrix records AGPL and missing-license examples and requires per-entry screening. The current original clean-room tree contains only 45 Markdown files and has no `LICENSES.tsv` or `PROVENANCE.md`; that absence is consistent with no third-party copies, but the mapping from reviewed upstream concept to independent author text is not machine-verifiable. Retain that attestation before bringing back any excluded source document or command corpus.

### 4. ARTEX — four hand-curated taxonomy quick maps

**Purpose and mechanism.** These are four JSON documents, not a taxonomy engine or complete upstream dump. `attack.json` has 12 top-level ATT&CK technique examples across 12 tactics; `cwe.json` has 12 weaknesses; `wstg.json` has 10 category examples; `sources.json` has four named standards families. Their titles include `quick map`, and the `wstg.json` description contains **“concise original verification prompts.”**

Examples from actual files:
- [attack.json](src/lasr/data/packs/artex/data/attack.json): `“Audit autostart registry keys, startup folders, services, and cron entries for unexpected additions by standard users.”` is associated with `T1547`.
- [wstg.json](src/lasr/data/packs/artex/data/wstg.json): `WSTG-BUSL-01` says “Replay, reorder, and parallelize workflow steps to test state machines, limits, pricing, and idempotency.”
- [sources.json](src/lasr/data/packs/artex/data/sources.json): `“Provides stable weakness identifiers that make root-cause findings comparable across code, design, and configuration reviews.”`

`T1190` queries work as text. By contrast, `external_id CONFUSION` correctly returns no hit: that is not a field in ARTEX's committed data. Neither JSON parsing to graph edges nor a route from a vulnerability ID to Plumb/redcat happens implicitly.

**Weak spots and overlap.**
- These are representative examples, not exhaustive or versioned official datasets. `sources.json` names standards but has neither release/version URLs nor per-record fetch provenance. Treating a 12-item CWE map as comprehensive coverage would be a false inference.
- A route like Plumb `vuln_authz_horizontal` → `CWE-862` → WSTG authorization requires an explicit relation. It currently stops at whole-file lexical search; ARTEX does not auto-normalize class aliases or validate mappings.
- V13 business-logic playbooks and report references can overlap `WSTG-BUSL-01`, while taxonomy labels remain disconnected from the target evidence and remediation fields.

**Improvements, high to low.**
1. **P0 — Add a validated, explicitly curated typed resolver and provenance manifest.** Use the existing `TaxonomyMapper` in `src/lasr/taxonomy.py` to resolve `plumb.vuln_authz_horizontal` to an actual `CWE-862` record, plus only its authored WSTG relation and referenced checks. Add taxonomic `schema_version`, upstream release/source URL, and license/origin record per map in `src/lasr/data/packs/artex/`. Tests must reject nonexistent IDs and assert each returned edge; never manufacture relations by matching words.
2. **P1 — Separate reference taxonomy from testing guidance and stale source claims.** Keep standard identifiers, names, and reference metadata independently typed from LASR's original prompts. Return `reference_kind` and source freshness in `read_pack` results so retrieval can prefer official metadata without treating the terse quick maps as exhaustive. V13 examples should carry their own citation and link to the canonical category, rather than masquerade as standard definitions.

**Licensing/provenance.** ARTEX historical repository material is documented as AGPL-3.0, while reference datasets embody separate ATT&CK/CWE/WSTG terms, including WSTG share-alike obligations where adapted material is used. The pack's description of the prompts as original is relevant but not a substitute for preserving any applicable third-party license and attribution. The four current files have no local license or notice records and the source index gives only family names. Determine which identifier/name/check text is original versus adapted, record it, and preserve applicable terms before expansion; that is a verification need, not a conclusion that current snippets violate a license.

### 5. Decepticon — 48 broad operational-reference workflows

**Purpose and mechanism.** Forty-eight `SKILL.md` files sit under `skills/shared/**` and `skills/standard/{analyst,dfir,post-exploit,workflow}`. Coverage includes C2, SOC, DFIR, evasion, OPSEC, adversary emulation and reporting, while the skill filenames place all of them in a single undifferentiated text corpus.

[dfir/memory-forensics/SKILL.md](src/lasr/data/packs/decepticon/skills/standard/dfir/memory-forensics/SKILL.md) says:

> “Preserve the original image, store reports and extracted artifacts with hashes, and document limitations.”

Its boundary note is explicit:

> “No memory images, symbol packs, or tool binaries are bundled; use approved local forensic assets.”

[post-exploit/c2-framework-selection/SKILL.md](src/lasr/data/packs/decepticon/skills/standard/post-exploit/c2-framework-selection/SKILL.md) is an inventory/record-keeping checklist, not a C2 engine. Its review directions include:

> “Review authentication, role separation, transport security, channel options, payload compatibility, and data retention.”

The available sections are `Purpose`, `Inputs`, `Procedure`, `Verification signals`, `Escalation or false positives`, and `Reference data boundary note`. These are quiet, static references; runtime policy and tools remain elsewhere.

**Weak spots and overlap.**
- Filename `SKILL.md` invites an assumption of executable Agent Skills compatibility, but 48/48 files have no frontmatter and manual loader registration collapses to one custom name. There is no C2 correlation engine, telemetry parser, memory parser, or input schema in this pack.
- Operational content includes C2 framework-selection, long-haul session, staggered jitter, redirector, and stealth infrastructure topics. That breadth needs accurate filters and validators; a `Reference data boundary note` and generic prerequisites alone do not make text executable, nor do they test the described safeguards.
- Redcat duplicates framing across C2 redirectors, health, resilience, migration, DNS/HTTP, allocation controls and DFIR. Decepticon also duplicates offensive SSRF coverage with Plumb. Unstructured V13 or unrelated reports do not trigger these workflows to become DFIR/C2 tools; adding more tokens simply compounds routing ambiguity.

**Improvements, high to low.**
1. **P0 — Create explicit operational adapters and typed capabilities, with fail-closed validation.** Use stable names such as `decepticon.dfir.memory_forensics` derived from directory path plus a generated metadata sidecar; do not rely on `SKILL.md` basename. Convert its actual `Inputs` and `Verification signals` into required inputs/result fields and wire only existing runtime gates. Registry tests must show all 48 distinct IDs and no overwrites. Treat C2 resource/status scripts as unbundled dependencies, never assume they exist or auto-download them.
2. **P1 — Implement the redcat canonical merge, then add defensive intent filters.** Preserve the defensive/evidence-oriented specialized variants, remove boilerplate duplication through relations, and keep physically bundled references aligned with the actual tree. Test that DFIR acquisition questions retrieve process-validation guidance and C2 inventory questions do not masquerade as proof of operational access.

**Licensing/provenance.** The research matrix identifies upstream Decepticon `ee8f895d…` under Apache-2.0 but warns that its third-party corpus needs separate review. Current Decepticon is LASR-original clean-room text with no upstream license or third-party notice tree, not evidence that those external assets were redistributed. Current lack of per-item authoring records still needs remediation before any third-party scripts/tool profiles are reintroduced.

## V13 / unstructured content proliferation observations

The comparison snapshot captured the working-tree `lasr-web2` directory and a working manifest generated `2027-01-02` with 17 packs and 1,093 items. **V13 still has 0 committed items at the frozen commit.** The captured working directory had **20 files, 288,697 bytes**, all manifest-listed at capture: one top-level README, nine playbooks, six small `SKILL.md` files, one `references/README.md`, and three JSON references. This comparison is of the current `lasr-web2` family, not an invented V13 taxonomy graph.

- V13 [web-ssrf/SKILL.md](src/lasr/data/packs/lasr-web2/skills/standard/web-ssrf/SKILL.md) says: “Send IPv4 decimal/hex/octal and IPv4-in-IPv6 variants.” This is a distinct bounded variant example that could enrich the canonical Plumb SSRF flow. It is currently just another small text document among duplicates, not a relation to ARTEX `CWE-918`.
- [disclosed-web2-patterns.md](src/lasr/data/packs/lasr-web2/playbooks/disclosed-web2-patterns.md) says of one `$where` pattern: “Probe a benign side channel (e.g. return `_seq_no` or a marker property), not production secrets.” This useful constraint should be a structured evidence/verify condition, not remain only unstructured prose.
- The observed `references/h1-index.json` has **698 entry records** and identifies its source as `Gh0stSpy/HackerOne-Disclosed-Reports-Database + ajaysenr/HackerOne-Disclosed-Reports`; `references/external-skill-sources.json` has 21 entries. Actual indexed titles/URLs provide better provenance material than a generic `LASR-Original` label, but public accessibility is not proof of a redistribution license. Preserve these citations, capture upstream revisions/terms, and retain the large index as a separately addressed source catalog.
- `scripts/ingest_v13.py` is untracked at this baseline; its docstring describes normalizing traces into payload cards and merging them without deleting hand-authored entries. That makes versioning and overlap tests essential. New external/raw indexes must not silently change conclusions about the original five packs or erase distinctions between original methodology and observed third-party material.

## Cross-cutting licensing/provenance actions

1. **P0 — Add a reproducible authoring manifest before granting executable status.** Each current item says `LASR-Original` / `LASR contributors` and `source_commit = lasr-original-v1`. That symbolic value is not a local commit/tag and every `source_url` uses mutable `main`. Replace it with an immutable actual revision, preserve the original file SHA-256, and record authoring/derivation/review provenance. The [clean-room history](docs/superpowers/plans/2026-12-19-bundled-offline-packs.md#L313C1) is a useful start but not a per-file trace.
2. **P0 — Decode license labels explicitly.** All five have `license = LASR-Original` and both `license_files` and `notice_files` empty; the committed root [LICENSE](LICENSE) is Apache-2.0 and `pyproject.toml` says Apache-2.0. Declare that relationship as the exact license grant for original contributions rather than using a pseudo-SPDX origin label alone. If a later comparison finds copied/adapted upstream text, restore corresponding upstream attribution/notices under reviewed terms instead of treating clean-room provenance as already proven.
3. **P1 — Version the whole catalog and license provenance automatically.** Add source retrieval revision, author/reviewer, concept-source screen, entry-level origin, applicable upstream terms, and lost-payload exclusions to a generated release manifest. `manifest.json` needs schema validation and tests for every foreign/citation relation; provenance checks should be a distribution gate. This is especially important for V13 external skill/H1 references, where `LASR-Original` should not imply ownership of linked source material.

## Priority order across the five packs

| Priority | Pack | First action | Delivery paths |
|---|---|---|---|
| P0 | Plumb | Canonical roster/checks/playbook adapter; avoid adding more copies | `src/lasr/packs.py`, `src/lasr/skills.py`, `src/lasr/data/packs/plumb/`, `tests/test_packs.py` |
| P0 | Pojun | Address and link 33 actual entries; require real review/source metadata | `src/lasr/packs.py`, `src/lasr/data/packs/pojun/`, generated manifest |
| P0 | redcat | Merge the three verified Decepticon duplicates before general consolidation | `src/lasr/packs.py`, alias/index metadata, `tests/test_packs.py` |
| P0 | ARTEX | Curated ID resolver and exact source/license/version manifest | `src/lasr/taxonomy.py`, `src/lasr/data/packs/artex/`, manifest schema |
| P0 | Decepticon | Stable operational adapter plus typed inputs/results; no implicit tool execution | `src/lasr/skills.py`, `src/lasr/packs.py`, generated skill registry |
| P1 | All originals | Immutable authoring/license record plus manifest/index generation | `src/lasr/data/packs/manifest.json`, `src/lasr/fts5_index.py`/index writer, pack docs |

The highest-value architectural change is **canonical typed retrieval with source-aware relations**, not a larger corpus. Preserve checksummed original files as documented history, migrate canonical readers to those relations, validate each route and tool gate explicitly, then reduce duplicate prose and separate V13 evidence catalogs from original methods. No license infringement or untested empirical coverage superiority is asserted here.
