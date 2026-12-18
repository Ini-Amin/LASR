# Repo scan — BitterSecurity/Decepticon

| Field | Value |
|---|---|
| Repo URL | https://github.com/BitterSecurity/Decepticon |
| Commit SHA | `ee8f895dee7e5b521c9e75f5b3e33094a3370520` |
| Commit date | 2026-12-18T11:06:18+01:00 |
| License | Apache-2.0 (`LICENSE`) |
| scanned_at | 2026-12-18 |
| Language / size | Python + Rust + Go + TypeScript; 3,209 files, ~71 MB working tree. Markdown 1,031, Python 1,007, JSON 355, Rust 227, Go 159, TS 124. |
| Tests | `packages/decepticon/tests/` (incl. `tests/unit/sandbox_web/test_waf_detector.py`, `tests/unit/tools/test_coverage_frontier.py`); not run |
| Scan checkout | `/home/amen/Downloads/opencodejb/repo-scan-clones/Decepticon` (shallow clone, read-only scan, no repo code executed) |

Scope of scan: static structural and keyword review of `packages/decepticon/decepticon_sandbox/web/` (WAF detector + profiles), `runtime/sandbox-web/` (Rust port), skills tree, coverage-frontier tests, docs and core packages. Search terms included `waf, cloudflare, canary, owasp, cwe, taxonomy, frontier, honeypot, deception, skill, knowledge`.

## Architecture summary

- **Autonomous red-team platform.** Python agent core (`packages/decepticon/decepticon/`: agents, middleware, skillogy), sandbox/web-fetch sandbox (`decepticon_sandbox/web/`), Rust runtime (`runtime/`, `langgraph.json`), Go components, Docker Compose stacks (`docker-compose*.yml`), terminal CLI as the released OSS surface; desktop app unreleased.
- **WAF-aware web sandbox.** Live responses are classified by a profile-based WAF detector before the planner acts (`decepticon_sandbox/web/waf_detector.py`, 218 lines; Rust port `runtime/sandbox-web/src/waf_detector.rs`, 527 lines), driven by `waf_profiles.yaml` vendor profiles.
- **Skill corpus at scale.** 332 `SKILL.md` files under `decepticon/skills/` (standard/shared/plugins trees), a machine-readable skill graph (`skills/.graph/skills.cypher`) and a `skillogy/` builder that seeds graph nodes from YAML (`skillogy/builder/seeds*.py`, `seeds/asset_types.yaml`).
- **Coverage frontier with governance.** `seed_coverage_frontier` tool seeds blind-spot cells; duplicate seeding is rejected and a finish-gate blocks conclusion while cells remain (`tests/unit/tools/test_coverage_frontier.py`: "Coverage frontier seeding, waivers, and finish-gate blocking"). Untrusted-output middleware (`middleware/untrusted_output.py`, `_injection_detector.py`) frames target content.

## LASR-relevant findings

### (a) Canary / WAF vendor fingerprinting and blocking-vs-passive detection

The most developed WAF-classification design in the scanned set — profile-based, ranked, and remediation-aware:

- **Detectors return a ranking, never a single verdict** (`waf_detector.py` docstring: "Single-answer detectors cause cascading wrong plans when misfiring"). `DetectionHit(profile_id, confidence, signals)` pairs are tried by the planner in order.
- **Vendor profiles are data** (`waf_profiles.yaml`, 160 lines, schema-versioned, `last_reviewed` timestamp, "cross-validate if stale > 6 months"): `akamai_bot_manager`, `cloudflare_turnstile`, `aws_waf`, `datadome_probable`, `perimeterx_human`, `unknown_challenge`. Each profile declares detectors over product artifacts only — cookie names (`_abck`, `bm_sz`, `ak_bmsc`…), header globs (`X-Akamai-*`), `server_contains`, body strings — under an explicit **NO-SITE-NAME rule** (markers must generalize to any site running that WAF, never one hostname).
- **Multi-signal confidence gating:** e.g. Akamai `strong: 2` signals → 0.9, `weak: 1` → 0.6, explicitly noting "single marker insufficient" — the same false-positive lesson as LASR's 200+captcha fix, generalized.
- **Graceful degradation:** missing/invalid YAML or missing PyYAML falls back to an in-code `unknown_challenge` profile and surfaces `last_load_error()` in fetch traces instead of raising.
- LASR contrast: LASR's new canary picks one best vendor by weight and splits detected/blocking; Decepticon keeps *multiple ranked hypotheses* and pairs detection with remediation (below). Worth adopting the ranking idea; the vendor table itself overlaps LASR's.

`canary` hits (45 files) are mostly canary-*token* deception techniques inside skills/prompts (ICS, supply-chain, LLM-redteam packs) and `attack_catalog_19_2.json` — not a WAF canary mechanism.

### (b) WAF bypass / evasion strategy (authorized testing)

Equally developed, and explicitly profile-driven remediation rather than generic advice. Each vendor profile carries:

- `capabilities_needed` (e.g. `needs_js_exec`, `needs_real_tls_stack` — Akamai's 2.6 KB sensor script / BoringSSL detection notes);
- `tls_impersonate_candidates` — grouped curl_cffi fingerprint families to try in order (Safari first for Akamai), plus `tls_impersonate_avoid` lists of fingerprints empirically observed to hard-403, with "DO NOT hard-block — planner deprioritizes only" and quarterly-refresh warnings;
- `referer_strategies` (`self_root`, `google_search`, `none`), `url_transform_order` (`original`, `mobile_subdomain` — "strong observational win in SSR sites"), and `fallback_when_challenge` chains (e.g. `curl_grid_exhaust`: sweep impersonate × referer × URL combos, then `playwright_real_chrome`).

This is the "how does an agent legitimately get past a WAF in an authorized engagement" answer LASR lacks: LASR (correctly, for its stdlib scope) only *detects and paces*; Decepticon operationalizes *adaptation* inside the fetch sandbox. Any LASR adoption must respect scope/identification rules and stdlib constraints — the transferable part is the profile schema (detectors + needed capabilities + fallback ladder), not curl_cffi impersonation itself.

### (c) OWASP Top 10 / CWE taxonomy mapping

`owasp` 46 files, `cwe` 124 files, `taxonomy` 28 files — but the structured-taxonomy surface is the **attack catalog** (`decepticon-core/.../attack_catalog_19_2.json`) and skill metadata rather than a finding-time classifier. CWE/OWASP identifiers appear as catalog/skill annotations consumed by prompts and the verifier pack (`skills/plugins/verifier/bounty-report/SKILL.md`, `skills/shared/finding-protocol/SKILL.md`). Unlike LASR's new `taxonomy.py`, there is no evidence of deterministic text→CWE mapping at finding-record time; taxonomy here is curated knowledge organization.

### (d) Skills / knowledge-base design

- **Scale + graph:** 332 `SKILL.md` packs organized standard/shared/plugins, indexed into a Cypher skill graph for traversal-based selection; `skillogy/` builds/seeds that graph from YAML asset types. Selection is graph-aware, not LASR's keyword specialist routing.
- **Knowledge (`knowledge` 257 files):** heavy docs corpus (1,031 Markdown files incl. `docs/{adr,design,features,engineering}`) plus the WAF profiles as structured knowledge. `model-catalog/` pins model metadata — a small operational-knowledge idea (capability registry) LASR could mirror for providers.
- Middleware treats target output as untrusted (`untrusted_output.py`), so skill content and target content have explicit trust separation — conceptually aligned with LASR's `_untrusted` framing.

### (e) P5 TTDA / deception / trust

`deception` 10 files, `honeypot` 2 files. The platform's *name* notwithstanding, counter-deception against honeypot targets is thin in-repo: canary-token techniques live inside offensive skill packs, and the trust machinery is untrusted-output framing + injection detection. LASR's structured honeypot assessment (P5 slice) is more deliberate than anything found here; Decepticon's strength is elsewhere (WAF/frontier/skills).

### (f) P6 code / context intelligence

The skill graph + skillogy builder is a context-intelligence system for *skills*, and `middleware/_injection_detector.py` polices context ingress. No target-codebase indexing found; context engineering effort goes into skill retrieval and prompt catalogs (`agents/prompts/standard/*.md` per-operator prompts) rather than P6-style code graphs.

### (g) P7 autonomous runtime / orchestration

LangGraph-based agent runtime with a Rust sandbox runtime opt-in, sandbox-isolated web fetching (where WAF handling lives), and a governed coverage frontier: cells are seeded explicitly, duplicates rejected by error contract, waivers recorded, and a **finish-gate blocks** conclusion over open cells (`test_coverage_frontier.py`). That is the same obligation-model as LASR's frontier gate, arrived at independently — good external validation of the design.

### (h) Other high-value items

- `attack_catalog_19_2.json`: a versioned, machine-readable attack catalog (technique — including canary-token entries) usable as a taxonomy backbone.
- Profile YAML hygiene rules (site-name prohibition, staleness timestamps, quarterly refresh notes) are directly reusable as LASR canary-table maintenance policy.
- Bilingual README/docs (EN/KO) and extensive ADR/design docs — documentation discipline LASR's `docs/research/` is starting to match.

## What to borrow / what not to copy (license)

Apache-2.0 — borrowing with attribution is permitted, including the profile schema idea and YAML structure. `THIRD_PARTY_LICENSES.md` covers vendored/referenced corpus content (`skills/_corpus/`, e.g. PayloadsAllTheThings MIT), so repo-level Apache-2.0 does not automatically cover that corpus:

- **Borrow:** ranked multi-hypothesis detection (vs LASR's single best vendor); multi-signal confidence thresholds; profiles-as-data with staleness metadata and NO-SITE-NAME rule; remediation fields (`capabilities_needed`, fallback ladder) as *advisory* canary metadata for the planner; frontier waivers + finish-gate wording; skill-graph indexing if LASR's skill corpus grows.
- **Adopted (clean-room):** ranked WAF hypotheses and advisory-only remediation labels in `src/lasr/canary.py`; schema concept only, no upstream code/YAML/tables copied.
- **Do not copy:** TLS-impersonation candidate/avoid lists (empirical, fast-staling, and outside LASR's stdlib fetch model); the Rust/Python dual implementation; LangGraph runtime. Treat vendor lists as priors to re-validate, exactly as the YAML itself warns.

## Scan limitations

Shallow single-commit clone; large tree (3,209 files) sampled at the WAF sandbox, frontier tests, skills layout and catalog — not every skill pack or the Rust detector's internals were read line-by-line. Keyword counts are presence counts; `cwe` (124) includes catalog/testdata volume.
