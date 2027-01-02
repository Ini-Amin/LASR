# Vendored pack comparison: upstream working models versus LASR

## Executive result

This read-only comparison covers `claude-bug-bounty`, `claude-red`,
`claude-bughunter`, and `reverse-skill` in this LASR working tree. Three absent
upstream caches were shallow-cloned under `/tmp`; BugHunter was also materialized
at its original pin. No upstream installer, skill, script, payload, or target
interaction was executed. No existing LASR source or pack file was edited.

**Final coherent comparison snapshot:** manifest SHA-256
`69f752627e652d78404aa49c1b38bd8e364f650a97fff8b62fc3ffe03d75c2ba`.
All **446** selected entries matched their declared SHA-256 and byte sizes.
All 446 physical files were listed; there were no missing or unlisted files.
**444** files byte-match an upstream Git blob at the appropriate per-item
source commit. The only two LASR-authored files are `reverse-skill/README.md`
and `claude-bughunter/NOTICE-LASR.md`.

| Pack | Manifest/physical entries | Upstream repo/file count used for omission accounting | Absent upstream paths | Exact upstream bytes |
|---|---:|---:|---:|---:|
| [claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) | **147** | 454 at `82f4512…` | **307** | **147/147** |
| [claude-red](https://github.com/SnailSploit/Claude-Red) | **82** | 96 at `6196ba7…` | **14** | **82/82** |
| [claude-bughunter](https://github.com/elementalsouls/Claude-BugHunter) | **181** | 483 at `62fb146…` | **303** including unbundled `NOTICE-LASR.md`; one LASR addition makes 181 = 180 upstream + 1 local | **180/180** at individual pins |
| [reverse-skill](https://github.com/zhaoxuya520/reverse-skill) | **36** | 646 at `d3498a1…` | **610** | **35/36**; README is local |

The 36 reverse entries contain four leaf skills plus 25 adjacent references and
one cross-module reference, three routing documents, `RULES.md`, one template,
LICENSE, and the local README. Counts above are files at a source path, not
claims of unique methodology or selectable agents. BugHunter has 489 files at
the observed newer commit, not 483; do not mix that whole tree with the stable
baseline counts.

### Priority findings

1. **The mechanism is a checksum-backed text library, not an upstream agent
   runtime.** Retained commands and YAML do not create slash commands, skill
   routing, progressive reference loading, MCP tools, or executable workflows.
   Port routing and command composition into reviewed LASR interfaces; do not
   import the executable application trees into this mechanism.
2. **Several useful upgrades were applied concurrently during this audit, but
   nine added source URLs are malformed.** `SKILL.md` and `OPENCODE.md` in CBB,
   `claude-skills.json` and `MINDMAP.md` in claude-red, and five reverse-skill
   routing/template records duplicate `/blob/<40-character-SHA>/<path>` in
   `source_url`. Hashes still pass because hashes do not validate URLs. Use
   `repo/blob/<commit>/<source_path>` exactly once.
3. **BugHunter needs mixed-source provenance, not a single content-license
   label.** It directly redistributes 8 skills and 12 commands originating in
   CBB under MIT, while BugHunter's added documentation uses CC BY 4.0. Keep
   both original license texts, `NOTICE`, `docs/credits.md`, the LASR corrective
   notice, and per-file licenses/origins. The raw MIT `LICENSE` record must not
   itself be described as CC BY content merely because it sits in this pack.
4. **Complete reverse-skill's bounded dependency set, rather than ingesting
   everything.** The audit's 37-file set has 26 present and **11 absent**: six
   pentest-tools references, five templates. Continue to omit scripts and
   arbitrary post-exploitation modules from passive retrieval.
5. **Deduplicate by identity and provenance, not by filename.** Nine shared
   CBB/BugHunter skill basenames all have different contents; there are **zero
   byte-identical cross-pack `SKILL.md` pairs**. Nine differing files are not
   safe to merge by name alone.

The initial coherent audit baseline was **406 entries** (145/80/175/6), with
manifest digest `22865852a712b7fa50b8b27e685ddbf41b5b88a91b5137ad4466bb004b9bf539`.
Another actor concurrently added 40 entries and corrected some metadata. This
report records that final 446-entry snapshot rather than concealing the changes
or pretending they are all upstream behavior. Source verification must be rerun
against the eventual settled tree; no count from an intermediate intermediate
state is presented as the final result here.

## 1. Upstream commits versus LASR manifests

| Pack | LASR per-item source commits | Observed upstream clone HEAD | Conclusion |
|---|---|---|---|
| CBB | all 147 at `82f4512ec432765297c36e6b3ef7dc3fe5a58be2` | same | matches; every file exact |
| claude-red | all 82 at `6196ba7464662de34e8744d359f175d1a7bca530` | same | matches; every file exact |
| BugHunter | **180 at original `62fb146c61d97b9d047f702db37ddfc85d7150b0`; 1 at `371f5fe4975a4920daaa6001a7e01556e5a461fa`** | `371f5fe…` | mixed pins are intentional only when each item is checked at its own commit |
| reverse-skill | all 36 at `d3498a1ecd8960ea7c2cca45a90a4de61bba5e42` | same | matches; 35 files exact, README is local |

The BugHunter 180 includes five newly added documentation files whose contents
are identical at old/new commits, plus 175 original files. `NOTICE-LASR.md` is
the one record marked `371f5fe…` **but is not at that upstream pin**. It is a
LASR-authored notice; give it a LASR origin and do not use an unrelated upstream
commit as its provenance. The local reverse README similarly needs an explicit
local origin, not an upstream source commit.

Three actual vendored content files differ between BugHunter pins:

- `commands/report.md`;
- `skills/offensive-osint/references/recon-stack.md`;
- `skills/triage-validation/SKILL.md`.

Their original item pin remains `62fb146…` and their bytes match it. Upstream
also has engine/eval changes outside the passive subset. Refresh these three by
review and per-file pin update, not by setting the pack-level HEAD and declaring
all older content verified against it. No reachable-commit count is inferred
from shallow history.

## 2. What LASR retains and drops mechanically

[`packs.py`](../src/lasr/packs.py) resolves only manifest-listed files beneath
its pack root, verifies SHA-256 and byte sizes, rejects missing, unlisted, and
symlinked paths, and provides bounded deterministic search and paginated reads.
Read output is limited to 20,000 characters per call. LICENSE, notice, and
metadata kinds are excluded from search. Routes, catalogs, and command files
are useful indexed text, not registered host behavior.

LASR therefore retains the source words, item identifiers, tags, titles,
license metadata, and an offline non-executing supply boundary. It does **not**
implement the following merely by copying files:

- Agent Skill activation, trigger hierarchy, and parent/router dependencies;
- `allowed-tools`, `disable-model-invocation`, model/effort, or argument-hint
  behavior;
- slash-command registration, command transitions, plugin hooks, or MCP;
- automatic loading of `references/foo.md`, templates, or declared
  `depends_on` targets;
- scripted evidence collection, persistent engagements, or verifier behavior.

Every source commit used for byte comparison was read directly from Git objects,
not from a possibly mutated upstream worktree. Selected CBB/BugHunter items
nine times share the same basename, but all nine are different. Their
provenance does not imply literal duplication.

### Cross-pack upgrades still needed

- Model routers and declarative reference dependencies explicitly. Implement a
  bounded read-only expansion operation for an allowlisted router and selected
  references; do not execute file directives.
- Translate slash commands into LASR-native scope, recon, validation, evidence,
  and reporting transitions. Do not import `allowed-tools: Bash(...)`.
- Validate complete `source_url` strings against direct `source_path` and
  `source_commit`, including the source repository. Test for the nine repeated
  URL patterns described above.
- Add a `derived_from`/`origin` distinction when a direct source vendors another
  project. Direct byte provenance and original copyright provenance differ.
- Make local editorial documents explicitly `LASR-Original` (or an explicit
  documentation license), with LASR origin, rather than inherited upstream
  commit/authorship. Do not count them as upstream skills.

## 3. claude-bug-bounty

### Upstream working model

This is a layered hunting application and Agent Skill tree. Root `SKILL.md` uses
condition/signal categories to choose recon, hunt, Web3, validate, reporting,
chain, and autopilot workflows. The larger leaf
`skills/bug-bounty/SKILL.md` is a different coordinator with an updated
reference topology and tool guidance; it is not a duplicate of root. Specialist
skills consume adjacent references. Slash commands provide ordered workflows,
not just searchable skill aliases. A Go application supplies memory, findings,
MCP/tools, transcripts, forms, report/eval behavior, and agent execution.

### Bundle versus upstream

The final 147 entries are:

- **25 leaf skills**, all upstream leaf `SKILL.md` files;
- **59 references**: 58 originally selected skill-support documents plus root
  `OPENCODE.md`;
- **46 playbooks**: 42 command files, `commands/README.md`, and three rule docs;
- **15 Web3 knowledge files**, the complete documentation under `web3/`;
- root `SKILL.md` as **one routing** item and `LICENSE` as **one license**.

The README's “33 command” overview is an approximate family grouping. The Git
tree counts 42 command Markdown documents, plus `commands/README.md`. Likewise,
25 skills means 25 leaf skills, excluding the root router. LASR now retains that
root, which closes the original missing-peer/router gap, but not its activation
semantics.

The **307 absent upstream paths** break down without double counting:

| Omitted group | Count | Recommendation |
|---|---:|---|
| `bughunter/` application/agents/memory/MCP/tools/wordlists | 139 | keep out of passive packs; port desired behavior to LASR-owned code separately |
| `tests/` | 86 | do not vendor or reinterpret upstream tests as LASR validation |
| `docs/` | 23 | selectively port architecture/MCP/scope semantics |
| `assets/` | 8 | omit |
| `.github/` | 9 | omit CI from knowledge |
| Root `README.md`, `CLAUDE.md`, `AGENTS.md`, `ADOPTERS.md`, `CHANGELOG.md`, `FAQ.md` | 6 | policy/provenance review; root `SKILL.md` and `OPENCODE.md` are now retained separately |
| `.claude-plugin/plugin.json`, `.claude/settings.json`, two hook documents/config | 4 | review but do not install hooks silently |
| `scripts/README.md` and three scripts | 4 | omit executable helpers |
| `demo/` | 3 | omit lab app |
| `netflix-privacy-analysis/` | 10 | omit engagement/output material |
| `TERMS.md` | 1 | review and retain a source-note pointer; optional static reference |
| Root `MANIFEST.in`, Go/Python/test/requirements/example configs | 6 | omit runtime configurations |
| Four install/uninstall scripts | 4 | omit |
| `skills/jsmax/scripts/fetch_js.py` | 1 | deliberately not a pack reference |
| `site/README.md` and `site/index.html` | 2 | omit website |
| `.gitignore` | 1 | omit |
| **Total** | **307** | these are not 307 missing vulnerability skills |

### Concrete next steps

1. Keep the newly added root router and `OPENCODE.md`, fix their malformed
   URLs, and map root-to-leaf/reference relationships. Keep the root and leaf
   coordinators distinct.
2. Port scope/recon/hunt/validate/report/chain transitions into LASR actions.
   Preserve all 59 reference files and the command/rule/Web3 text; classify
   commands uniformly rather than treating them as generic knowledge.
3. Continue using root `LICENSE` and MIT records at `82f4512…`, preserving
   copyright **2026 Claude Bug Bounty Hunter Contributors**. `shuvonsec &
   Claude Bug Bounty Hunter Contributors` is appropriate manifest attribution;
   the license notice itself must remain intact. `TERMS.md` is the remaining
   licensing/provenance document worth review.

## 4. claude-red

### Upstream working model

At this pin the shape is `Skills/<23 categories>/<skill>/SKILL.md`, plus
`claude-skills.json`, `MINDMAP.md`, documentation, installer/converters, and CI.
It is a catalog of **79 leaf skills**, not a root level/typed playbook runner.
The catalog indexes skill names/categories/paths; MINDMAP supplies the domain
map; `install.sh` copies files into Claude/Codex/Gemini locations.

There are **zero upstream command files and zero files beneath `references/`
directories at this pin**. Operational shell examples are embedded in skill
Markdown. Do not recommend dummy reference/playbook files to imitate CBB.

### Bundle versus upstream

All 79 leaf skills and root `LICENSE` were already retained. The concurrent
upgrade adds `claude-skills.json` (`catalog`) and `MINDMAP.md` (`routing`), for
**82/96** entries, all byte-identical at `6196ba7…`. These complete the useful
static selection layer but not runtime catalog-driven retrieval.

The remaining **14 omissions** are:

- `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` (4);
- `convert_skills.py`, `regen_index.py` (2);
- `tools/build_manifest.py`, `install.sh` (2);
- three `.github/workflows/` files (3);
- `.gitattributes`, `.gitignore`, and `assets/banner.png` (3).

### Concrete next steps

1. Preserve the two newly added files and repair their duplicated source URLs.
   Validate all 79 catalog paths against bundled skills, each exactly once,
   across 23 categories; index this catalog from the same source pin.
2. Use category/domain selection instead of choosing only by token overlap.
   Keep namespaced item IDs and do not merge same-named skills across sources.
3. Optional `README.md` can be metadata for provenance, but installer/marketing
   instructions must not be represented as installed LASR capability. `SECURITY.md`
   is review context, not a LASR security control.
4. Preserve MIT attribution **2024-2025 SnailSploit / Kai Aizen** and root
   `LICENSE`. Continue excluding installers/converters/CI. AD credential theft,
   destructive operations, persistence, and exploitation methodology require
   LASR authorization/destructive-action routing before any active capability.

## 5. claude-bughunter

### Upstream working model

BugHunter has **88 leaf skills**, **17 commands**, report-pattern corpora, and
a Python engine plus optional integrations. `ENGAGEMENTS.md` defines target,
authorization, scope, exclusions, rate limits, mode, constraints, and stop
conditions. Frontmatter triggers and commands coordinate intake, recon, hunts,
validation, reports, memory, chains, and Web3 work. Skills cite report-corpus
files as required supporting text. Commands are not interchangeable with the
88 skills, and orchestration is not accomplished by search alone.

### Bundle versus upstream

The 181 entries are **88 skills; 23 references; 49 knowledge; 17 playbooks;
2 licenses; 2 notices**, of which 180 are upstream and one is local. At the
baseline pin all 88 leaf skills, all 17 commands, all 48 hunt guides plus index,
15 OSINT references, two OSINT support READMEs, and CVE coverage are present.
The five new upstream references are `ENGAGEMENTS.md`, `USAGE.md`,
`SECURITY.md`, `docs/multi-harness.md`, and `docs/credits.md`. New local
`NOTICE-LASR.md` acknowledges the license correction instead of changing the
upstream `NOTICE`.

The **303 absent paths** at the original 483-file tree are:

| Omitted group | Count |
|---|---:|
| engine | 100 |
| tests | 54 |
| docs (47 originally; `docs/multi-harness.md` now retained) | 46 |
| scripts | 22 |
| research (10) plus eval (16) | 26 |
| assets | 16 |
| three Python scripts plus font and its license under `skills/` | 5 |
| `cbh/` | 4 |
| `.github/` | 17 |
| root/config/integration paths | 14 |
| **Total** | **303** |

The last 14 comprise two `.claude-plugin` files; two `mcp/hackerone` files plus
`mcp_config.json`; `CHANGELOG.md`, `CONTRIBUTING.md`, `INSTALL.md`,
`README.md`, `RELEASING.md`; `.githooks/pre-commit`, `.gitattributes`,
`.gitignore`, and `pyproject.toml`. This is intentionally **not** the initially
absent root `CLAUDE.md`: that recommendation was dropped after review because
it is a generated host/policy document, not a required content dependency.

Only the five previously absent `skills/` files are non-Markdown helpers/font
licensing artifacts. All actual skill modules are retained. Don't characterize
308 or 303 omitted engine/test/eval files as missing independent skills.

### License/provenance handling

Upstream's own credits disclose the directly bundled CBB foundation: eight
skills (`bb-methodology`, `bug-bounty`, `bugcrowd-reporting`, `meme-coin-audit`,
`report-writing`, `security-arsenal`, `triage-validation`, `web2-recon`) and
12 derivative commands (`autopilot`, `chain`, `hunt`, `intel`, `memory-gc`,
`pickup`, `recon`, `remember`, `report`, `scope`, `surface`, `token-scan`).

- CBB's actual root `LICENSE` is MIT with copyright
  **2026 Claude Bug Bounty Hunter Contributors**. Preserve its full text; do
  not relabel it CC BY or replace its notice with a bare SPDX string.
- BugHunter's `LICENSE` is MIT with copyright
  **2026 Sachin Sharma**; `LICENSE-CONTENT` is CC BY 4.0. They govern different
  declared strata. Keep both, plus `NOTICE`, `docs/credits.md`, and
  `NOTICE-LASR.md`.
- The 20 foundation-derived items now carry `MIT`, rather than the initial
  bug of all 175 records carrying CC BY. At the final snapshot the pack has 20
  MIT-labeled and 161 CC-BY-labeled entries. Audit these directly rather than
  inferring mixed rights from pack-level `license: CC-BY-4.0`.
- Keep direct byte source `elementalsouls/Claude-BugHunter` separate from
  `derived_from: shuvonsec/claude-bug-bounty`. Rechecking the original CBB
  material is important because LICENSE/copyright and “<39>43 commands” prose
  have drifted upstream. The BugHunter URL itself presents even inconsistent
  command-count prose; use its explicit file inventory.
- Classify a license text as `kind: license`, while recording the applicable
  content licenses separately. Otherwise the raw MIT file can misleadingly
  inherit the pack's CC BY metadata.

### Concrete next steps

1. Keep the newly added five documents and corrective notice; give the notice a
   true LASR-local origin and source commit rather than `371f5fe…`.
2. Add command-to-specialist/report/evidence dependency edges. Keep claim review
   and scope gates in LASR, not upstream scripts.
3. Preserve 15 OSINT references and disclosed-report corpus links. Do not
   enumerate generated dashboards/fonts or execute dashboard/H1/secret helpers.
4. Continue excluding engine, MCP, `cbh/`, installers, evaluations, engagement
   data, and automatic credential checks from the text bundle. If any behavior
   is wanted, implement and validate it as a separate LASR capability.
5. When deduplicating against CBB, compare all nine same-named skills and all 12
   command families semantically under their two provenance paths. Keep stable
   source IDs; replace duplicates only after preserving deliberate differences.

## 6. reverse-skill

### Upstream working model

Root `skills/SKILL.md` routes entry signal to router; `routing.md` selects an
initial case; `MASTER-ROUTING.md` supplies the cross-chain/phase map. Four
`cases/*.md` scripts are deliberately excluded: they invoke scripts and agent
runners, unlike static routing. `RULES.md` is modular do/don't policy;
`skills/tool-index.md.template` dynamic local-tool discovery. The four retained
workers use adjacent references/templates and external stop/evidence gates.
A generated `CLAUDE.md` and the README chart describe this ecosystem; they are
not necessary skill instruction and should not override LASR.

### Bundle versus upstream

At the final snapshot, LASR has **36** physical files:

| Kind | Count | Exact composition |
|---|---:|---|
| skill | 4 | `skills/{api-security,js-reverse,patch-diff-exploit,pentest-tools}/SKILL.md` |
| reference | 26 | 25 adjacent references plus one cross-module reverse-engineering reference |
| routing | 3 | `skills/{SKILL.md,routing.md,MASTER-ROUTING.md}` |
| template | 1 | `skills/tool-index.md.template` |
| license | 1 | upstream MIT `LICENSE` |
| metadata | 1 | LASR-authored README |

The references consist of **2 api-security + 12 js-reverse + 3 patch-diff +
7 pentest-tools = 24 adjacent**, plus `skills/reverse-engineering/references/
nonpe-format-cookbook.md` (1). Together with `RULES.md`, which is classified as
`reference`, that gives 26 reference entries.

There are **46** SKILL entry points upstream. The master router and four leaf
skills are retained, so **41 leaf/nested SKILL entry points remain absent**.
All 41 are listed below. This is not a recommendation to ingest them all.
**610/646** upstream paths are absent. The four scripts under `cases/` are not
included in the recommended static routing layer.

Initial six-record provenance errors were mostly corrected during this review:
copied skills/references/LICENSE have direct upstream URLs and kinds; README is
now metadata instead of skill; five exact routing/template files were added.
Remaining defects are:

- New five routing/template `source_url` values duplicate URL/file/commit.
- The pack-level `source_path` is still destination
  `src/lasr/data/packs/reverse-skill`; use an upstream root such as `skills`
  where the model expects repo-relative paths, retaining destination separately.
- The local README remains marked with upstream `d3498a1…` and
  `path = src/lasr/data/packs/...`. Separate LASR origin from upstream commit.
- README says “Curated subset (30 documents) of [upstream]” and “Only SKILL.md
  documents and the license were copied.” At this snapshot there are 35
  upstream files (34 Markdown plus one template), the local README, and a
  total of 36 entries. Its old 30-document count and claim to copy only skills
  are both wrong.
- `scripts/ingest_external_skills.py` still assigns destination-local
  `source_path`, LASR source URL, and uniform `skill` kind during generation.
  Use declared upstream paths/kinds/local origin explicitly; don't repeat those
  bugs on the next refresh.

### Exact dependency upgrade

The audit's selected 37-file static closure is:

- the complete 2 api-security references, 12 js-reverse references,
  3 patch-diff-exploit references, and 14 pentest-tools references;
- the 5 pentest-tools templates `scope.md`, `task_plan.md`, `progress.md`,
  `findings.md`, and `rules.md`;
- `skills/reverse-engineering/references/nonpe-format-cookbook.md`, which the
  retained JS skill explicitly reads, without importing that whole module.

**26 are already retained. Exactly these 11 remain:**

- `skills/pentest-tools/references/ai-pentest-agents.md`
- `skills/pentest-tools/references/ai-pentesting-landscape-2026.md`
- `skills/pentest-tools/references/kali-mcp-ecosystem.md`
- `skills/pentest-tools/references/msf-protocol.md`
- `skills/pentest-tools/references/network-attack-defense.md`
- `skills/pentest-tools/references/nuclei-guide-2026.md`
- `skills/pentest-tools/templates/findings.md`
- `skills/pentest-tools/templates/progress.md`
- `skills/pentest-tools/templates/rules.md`
- `skills/pentest-tools/templates/scope.md`
- `skills/pentest-tools/templates/task_plan.md`

Do not add guessed `authn-authz-oidc`, `business-logic`, or `recon-workflow`
paths under these modules: they are absent at this pin. Similarly, do not
mistake a transient upstream working-tree modification for pinned source content.

Optional `skills/pentest-tools/src-hunter/SKILL.md`, its `LICENSE`, and a curated
Markdown methodology/reference/report set are useful for source/API review.
Do not automatically absorb the optional Go renderer and Archivo font assets;
retain their component-specific licenses if included.

For distinct capability gaps, shortlist `identity-federation`, `thick-client`,
`code-audit`, `browser-extension-reverse`, `database-security`, `case-review`,
and `email-security`, with their adjacent references after review. `cloud-k8s`
overlaps existing material; choose/dedupe deliberately. `ghidra-reverse` and
`ida-reverse` are optional deeper RE selections. Skip EDR bypass, malware,
weaponized post-exploitation, OT/radio/hardware, and complete reverse toolchains
by default: executable automation adds capability and policy burden, not a
simple documentation improvement.

### All 41 still-missing SKILL entry points

| Missing entry points (including two nested modules) |
|---|
| `skills/apk-reverse/SKILL.md` |
| `skills/attack-chain/SKILL.md` |
| `skills/binary-diff/SKILL.md` |
| `skills/binary-ninja-reverse/SKILL.md` |
| `skills/browser-automation/SKILL.md` |
| `skills/browser-extension-reverse/SKILL.md` |
| `skills/case-review/SKILL.md` |
| `skills/cloud-k8s/SKILL.md` |
| `skills/code-audit/SKILL.md` |
| `skills/ctf-sandbox/SKILL.md` |
| `skills/database-security/SKILL.md` |
| `skills/diagram-generator/SKILL.md` |
| `skills/digital-forensics/SKILL.md` |
| `skills/docs-generator/SKILL.md` |
| `skills/dotnet-reverse/SKILL.md` |
| `skills/edr-bypass-re/SKILL.md` |
| `skills/email-security/SKILL.md` |
| `skills/firmware-pentest/SKILL.md` |
| `skills/ghidra-reverse/SKILL.md` |
| `skills/go-rust-reverse/SKILL.md` |
| `skills/hardware-security/SKILL.md` |
| `skills/ida-reverse/SKILL.md` |
| `skills/identity-federation/SKILL.md` |
| `skills/llm-security/SKILL.md` |
| `skills/macos-reverse/SKILL.md` |
| `skills/malware-analysis/SKILL.md` |
| `skills/mobile-reverse/SKILL.md` |
| `skills/ot-ics/SKILL.md` |
| `skills/pentest-tools/src-hunter/SKILL.md` |
| `skills/protocol-reverse/SKILL.md` |
| `skills/pwn-chain/SKILL.md` |
| `skills/radare2/SKILL.md` |
| `skills/radio-sdr/SKILL.md` |
| `skills/reverse-engineering/SKILL.md` |
| `skills/reverse-engineering/dsl-vm-reverse/SKILL.md` |
| `skills/supply-chain-security/SKILL.md` |
| `skills/thick-client/SKILL.md` |
| `skills/threat-hunting/SKILL.md` |
| `skills/threat-intelligence/SKILL.md` |
| `skills/wifi-wireless/SKILL.md` |
| `skills/windows-ad/SKILL.md` |

The arithmetic is 46 upstream entry points = routing root + four retained leaf
skills + 39 other top-level modules + nested src-hunter + nested dsl-vm-reverse.
The master router is now present and therefore is not included among these 41.

## 7. Expected manifest/license contract

For new or corrected upstream records, use this invariant (other LASR-specific
fields may remain unchanged):

```json
{
  "path": "pack-id/destination/relative/path.md",
  "kind": "reference",
  "source_repo": "https://github.com/owner/repository",
  "source_path": "upstream/repo/relative/path.md",
  "source_url": "https://github.com/owner/repository/blob/FULL_40_CHAR_SHA/upstream/repo/relative/path.md",
  "source_commit": "FULL_40_CHAR_SHA",
  "license": "MIT",
  "attribution": "original copyright holder/project; preserve full notice files",
  "sha256": "...",
  "bytes": 0
}
```

`source_repo` is expected pack-level source metadata; it need not be duplicated
in every item if the implementation consistently derives it from the selected
pack. `source_path` means repo-relative source, **not** the LASR destination.
The `source_url` must contain `/blob/` exactly once and resolve to the same
source path/commit. Validate a mixed-origin file using its own item commit,
not just the pack HEAD. Local editorial records need an explicit local origin
instead of an invented third-party source.

### Actionable current manifest/license plan

| Pack | Immediate remaining file/metadata upgrades | Expected attribution and license treatment |
|---|---|---|
| CBB | retain newly added `SKILL.md`/`OPENCODE.md`; fix their URLs; explicit router/reference/command edges; optional `TERMS.md` review | root `LICENSE`, full **2026 Claude Bug Bounty Hunter Contributors** notice, MIT at `82f4512…` |
| claude-red | retain newly added catalog/mindmap; fix two URLs; validate same-pin 79 paths/23 categories | root `LICENSE`, full **2024-2025 SnailSploit / Kai Aizen** notice, MIT at `6196ba7…` |
| BugHunter | retain five integration/credit references plus corrective notice; fix raw LICENSE kind/license metadata; map mixed origins; optional `INSTALL.md` as clearly non-executed reference | keep MIT + CC BY 4.0 content distinction, CBB foundation notice, original BugHunter `LICENSE`, `LICENSE-CONTENT`, `NOTICE`, credits, LASR notice; don't force one license on all files |
| reverse-skill | 11 exact missing dependency files above; fix nine-pack URL issue where five are here; local README/provenance/wording; child-reference edges | MIT **2026 zhaoxuya520**, pinned upstream `source_path`/`source_url`/`source_commit`; add src-hunter license separately if selected; LASR README gets local origin |

After a settled refresh: count raw upstream paths using `git ls-tree -r`; select
only reviewed static documentation; calculate SHA-256 and byte lengths; compare
each source at its **item** pin with `git show <item-source-commit>:<source_path>`;
verify absence of unlisted files; validate URL shape and origin; and make no claim
that a copied CLI/helper/MCP/engine or upstream test run has occurred in LASR.

No OWASP score, coverage score, or security-test result is asserted. References
to upstream evals/tests describe repository structure only and were not treated
as reproduced validation.

## 8. Read-only verification performed

- Shallow-cloned CBB, claude-red, and BugHunter; used existing reverse-skill
  cache and an isolated BugHunter pinned worktree for original-pin comparison.
- Enumerated raw upstream files and SKILL entry points with `git ls-tree`.
- Independently compared selected file SHA-256/size values to the 446-entry
  snapshot and to the corresponding Git blobs at per-item commits. All selected
  hashes/sizes and listed/unlisted-file checks passed; 444 direct upstream byte
  matches and two local documents explain all selected files.
- Compared the 9 shared skill basenames between CBB and BugHunter rather than
  hashing basenames: all 9 differ; no cross-pack exact `SKILL.md` duplicate was
  found.
- Counted reference/template closure from the reverse-skill pinned tree and
  asserted every recommended remaining dependency exists upstream. The pinned
  adjacent distribution is 2 api, 12 JS, 3 patch-diff, 14 pentest references,
  plus 5 templates; one cross-module reference makes 37 selected files.
- Read upstream root/leaf routers, command/reference relationships, LICENSE,
  NOTICE, credits, and LASR's pack loader/ingestion code statically. Upstream
  code and its security instructions were **not executed**.

The key distinction is **integrity without semantic equivalence**: current
checksums demonstrate which files are bundled, not that command agents,
progressive disclosure, mixed-source attribution, source URLs, or claimed
validation work until those aspects are separately implemented and checked.
