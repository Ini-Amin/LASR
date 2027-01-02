# LASR pack copies and upgrades: comparison

> [!NOTE]
> Detection-quality evaluation has moved from synthetic-oracle activation to independently labelled real applications. This document remains an inventory and the narrow first A/B study, not proof of better vulnerability detection. See [Engineering principles](engineering-principles.md) and [Official ground-truth evaluation](benchmarks/official-ground-truth.md) for the replacement measurement contract.

## Scope and provenance

Baseline for counts is commit `648ec81b`. Changes below are the resulting working-tree state after the source-selected skill installation, enrichment and static router/catalog work. No claim is made that upstream installers, agents, MCP services or helpers are installed or running.

## What changed

| Pack / data | Baseline items | Current items | Substance of the upgrade |
|---|---:|---:|---|
| Total manifest | 13 packs / 1,015 items | **17 packs / 1,163 items** | vendor skills + companions, routing/catalog documents and source-integrity corrections |
| Payload set | 15 class files / **138 cards** | 22 class files / **922 cards** | **+784 cards**, classified and deduplicated by canonical units in the OWASP lab |
| `anthropic-cybersecurity-skills` | absent | **57** | 27 selected primary skills (including RESTler, SOAP/WSDL), 28 companion references, generated README and retained Apache licence |
| `reverse-skill` | absent | **36** | 4 primary skills, technical support references, routing tier, upstream MIT licence and LASR-generated README |
| `cyber-skills-web` | absent | **18** | 16 web/API methodology documents, MIT licence and generated README |
| `lasr-web2` | absent | **20** | LASR-authored playbooks/methodology and disclosed-report/CyberGym indexes |
| `claude-bug-bounty` | 145 | **147** | distinct root condition router and OPENCODE porting reference |
| `claude-red` | 80 | **82** | `claude-skills.json` category catalog and `MINDMAP.md` router |
| `claude-bughunter` | 175 | **181** | integration/porting/credits documents, per-file MIT foundation attributions and LASR corrective source notice |
| Plumb | 124 | 124 | canonical hashes preserved; no fake runtime claim |
| Decepticon | 48 | 48 | canonical hashes preserved; operative adapters are recommended below, not claimed |
| Pojun | 11 | 11 | 11 domain files / 33 entries preserved; typed entry IDs recommended below |
| redcat | 45 | 45 | canonical hashes preserved; dedup/decomposition is recommended below |
| Artex | 4 | 4 | canonical taxonomy quick maps preserved; typed joins remain a recommended upgrade |
| Payloads | 15 | 22 | includes new deserialization, request-smuggling, actuator, MCP, CSRF and business-logic class files |

**Counts count manifest entries, not autonomous executables.** A vendor `SKILL.md`, technical reference, licensing file or LASR-generated metadata file is not an upstream agent. No upstream Python scripts, host runners or installers are executed by the pack loader.

## Original working models versus LASR

### Original LASR original packs

Measured originals (Plumb, Pojun, redcat, Artex, Decepticon) have 232 files / 366,909 bytes; all hashes validate. They are searchable text through `PackLibrary`. They do not have frontmatter-driven agent routing or typed graph traversal. The optional manual skill loader cannot just point at those trees: nameless files collapse to one custom `skill` key. Most important gaps:

1. **Plumb:** its expert roster is not consumed by an adapter, so `AGENTS.md`, checks and playbooks are separate tokens rather than a canonical expert route.
2. **Pojun:** the 33 entries have no unique ID, schema version, validated linked next-entry or direct read by entry.
3. **redcat / Decepticon:** overlapping procedures should be canonical records plus named variants, not two competing indistinct text results.
4. **Artex:** its small ATT&CK, CWE, WSTG and sources maps need typed joins to accepted testable routes, not inference from text order.

Full evidence: `docs/analysis-original-packs.md`.

### Vendor originals versus LASR

- `claude-bug-bounty`: upstream has a root condition router plus composable slash-command and skill/reference models. LASR initially retained only leaf skills/text and did not represent those edges.
- `claude-red`: upstream is a category catalog + self-contained skill docs. LASR initially retained all leaf skills but not its index/map layer.
- `claude-bughunter`: upstream has 88 flat skills plus 17 slash commands, disclosed-report support and an optional execution engine. The LASR adaptation retains the static corpus and integration evidence, not host execution.
- `reverse-skill`: upstream is a phase/routing system with 46 `SKILL.md` entry points and companion templates/references, not only four web skills.

The upgrade preserves relevant static structure and reference closure, as listed above, while retaining LASR's non-executing pack boundary.

Full evidence: `docs/analysis-vendored-packs.md` and `docs/analysis-external-skills.md` (the latter was produced in a separate review worktree).

## Integrity and licence work

- All installed files are represented in the manifest with byte sizes and SHA-256 hashes; `PackLibrary.load()` / `tests/test_packs.py` passed in the final regression.
- `LICENSE` is classified `license`, `text/plain`; LASR-generated README/metadata is not marked as an upstream primary skill.
- External `source_path` and `source_url` point to pinned upstream commit paths, not LASR's own destination paths.
- claude-bughunter correctly retains pin `62fb146…`; its 8 skills + 12 commands with recorded foundation content have per-item **MIT** licence metadata, an origin note and foundation-specific attribution; other content retains CC-BY-4.0. The original NOTICE/NOTICE-LASR distinction is preserved, not silently rewritten.
- A nested `src-hunter` corpus is deliberately not copied because it has separate licence attribution; arbitrary upstream engine/script trees were not vendored.

## OWASP-shaped A/B lab test — measured, with limits

The offline benchmark compares baseline payload JSON from `git show 648ec81:...` against the enriched working-tree pack. It uses real LASR HTTP observations against nine deliberately vulnerable synthetic loopback endpoints and their fixed counterparts, not third-party production targets.

| Metric | Before | After (enriched) |
|---|---:|---:|
| Selected baseline/current source files | 15 / 22 | 15 / 22 |
| Deduplicated canonical units in selected nine classes | **96** | **575** |
| Activated vulnerable-endpoint units per run | **51** | **249** |
| Pack/oracle sensitivity per run | **53.125%** | **43.304%** |
| Shared positive units retained | 51/51 (**100%**) | 51/51 (**100%**) |
| Added-unit activation | n/a | 198/479 (**41.34%**) |
| Fixed-endpoint false positives | **0** | **0** |
| Benign-control retention | **100%** | **100%** |
| Positive-control hit rate | **100%** | **100%** |
| Transport/errors/unexpected responses/truncated responses | **0** | **0** |
| Five-run sensitivity spread | **0.0** | **0.0** |

Interpretation:

- **Absolute activated unique values increased from 51 to 249 per run** (+388%).
- The newly added material contributes **198 additional positive units**, while losing **none** of the 51 existing positives.
- **Whole-pack sensitivity declined by 9.82 percentage points** because the additional 479 current-only units have a 41.34% activation rate on these particular synthetic sinks. More files are therefore not an intrinsic quality or detection-rate improvement.

The full run contains 7,070 real loopback HTTP requests across five alternating A/B repetitions. It is deterministic in this lab, not an OOB/external real-world detection-rate claim. Tests permit no network targets, no actual shell execution, no XML external resolver, no real local sensitive-file read and no browser JavaScript execution. Synthetic HTML/SSRF/LFI/XML semantics are bounded, and one SQL dialect (SQLite) is used; off-context techniques can look inactive here without being generally invalid.

Artifacts: `artifacts/owasp-comparison/comparison-report.json`, `input-payloads.json`, `probe-results.jsonl`, `owasp-comparison.har`, `run-console.txt`. Reproduce from repo root with:

```bash
python artifacts/owasp-comparison/run_owasp_comparison.py --repo-root . --output-dir artifacts/owasp-comparison
python -m pytest tests/test_owasp_benchmark.py -q
```

## Prioritized development recommendations

1. **Context-select before firing payloads.** Use authoritative surface probes (server/CRS headers, JavaScript stack, path/algorithm scope, controller field shape, known SSRF policy) to choose high-yield cards first. Expand only after a related evidence gate fails open. Do not blindly fire 922 cards; cap per-context run and track new-unit yield.
2. **Manifest dependency edges.** Add typed `router`, `parent`, `requires_reference` and `next_items` relations to routed records, with validation and a bounded read-only expansion function. Use it for CBB root/router, C-RED's JSON catalog→skill relation and BugHunter commands→skill/report dependencies. Do not interpret upstream `allowed-tools` or scripts as authorized commands.
3. **Canonical expert adapters for original packs.** Stable IDs such as `plumb.vuln_ssrf` returning `AGENTS` + check + linked playbook with a common overview relation. Tests should assert that only the selected references are loaded; hash-preserving originals remain immutable.
4. **Pojun entry IDs and resolver.** Address exactly 33 entries per documented domain with deterministic domain/title slugs, schema checks and within-domain neighbors. Map relations to canonical Plumb/ARTEX entries only after source review rather than extending with arbitrary metadata.
5. **redcat/Decepticon canonical variants.** Create curated alias mapping for overlapping commands/scripts; parse common `When to use`, `Workflow`, `Signals and validation`, `Pitfalls` and `Output contract` fields rather than firing raw text commands automatically. Preserve both the chain-of-custody variant and the tool-specific procedure.
6. **ARTEX typed joins.** Resolve ATT&CK/CWE/WSTG IDs to reviewed canonical cases. Do not claim full MITRE ATT&CK coverage from the existing 12-entry quick map.
7. **Extend A/B benchmark to real target classes only under opt-in scope.** Use authenticated/scope-authorized vulnerable apps elsewhere in a separate local harness. The current nine synthetic sinks are proof of this payload pack's measured activation, not general LASR agent accuracy or real-world exploitability.

None of these recommendations is claimed implemented merely because their routing/pack text is present; the installed static docs and the successful actual commands/tests are the implemented portion.

## Final relevant regression

Command: `python3 -m pytest tests/test_packs.py tests/test_v085_verifier_gaps.py tests/test_v086_waf_profiles_asset_graph.py tests/test_v087_hardening.py tests/test_v088_v13_enrichment.py tests/test_v089_sources_enrichment.py tests/test_v090_external_cybergym.py tests/test_phase4_verifiers.py tests/test_verifier.py tests/test_owasp_benchmark.py -q`

**97 tests passed.** These include pack hash/provenance checks, external-document and curated-patch evidence checks, owner-account harness boundaries and the offline OWASP-shaped loopback test oracles.
