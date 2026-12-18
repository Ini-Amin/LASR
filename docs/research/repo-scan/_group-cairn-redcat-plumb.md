# Group scan — Cairn, redcat, Plumb

| Field | Value |
|---|---|
| Group | oritera/Cairn, aels/redcat, Exploit-Garbage/Plumb |
| scanned_at | 2026-12-18 |
| LASR target license | Apache-2.0 (`/home/amen/Downloads/opencodejb/LASR/LICENSE`, `pyproject.toml:11`) |
| Repo licenses | Cairn AGPL-3.0; redcat MIT glue with heterogeneous per-upstream library licenses; Plumb Apache-2.0 |
| Scan mode | Shallow depth-1 clones under `/home/amen/Downloads/opencodejb/repo-scan-clones/`; static read-only review; no repo code executed |
| Per-repo reports | `oritera-Cairn.md`, `aels-redcat.md`, `Exploit-Garbage-Plumb.md` in this directory |

| Repo | Commit SHA | Commit date | Language / size | Per-repo report |
|---|---|---|---|---|
| oritera/Cairn | `8e7e0ea67552383851dfcabfba0c4e9c8d007878` | 2026-09-07 | Python; 101 files, ~9.3 MB | `oritera-Cairn.md` |
| aels/redcat | `d3008151d627438e0bb7f479ad8903949f1c6b21` | 2026-12-16 | Markdown corpus + Python router/gates; 9,301 files, ~159 MB | `aels-redcat.md` |
| Exploit-Garbage/Plumb | `ea792b4e5d504993bedbeabf18023b69bb28b3bf` | 2026-12-18 | Python 3.13 + TS/React; 1,241 files, ~18 MB | `Exploit-Garbage-Plumb.md` |

## 1. Independence and lineage

The three are independent codebases, not forks of each other. Their overlap is conceptual: all three separate **what to try next** from **how a worker executes it**, and all three keep durable state outside the worker prompt. They should still be read as three different layers of one stack:

- **Cairn** — domain-free state-space search substrate: graph state, dispatcher loop, task contracts, worker adapters. No security content of its own.
- **redcat** — technique knowledge layer: one routed entry skill over a manifest-indexed, tiered, license-audited corpus of 1,687 clusters.
- **Plumb** — governed execution layer: policy kernel, action permits, admission, delivery validation and repair, metering, and an expert knowledge roster (51 expert packs in `content/experts/roster.json`; `modules/knowledge/README.md:28` says 67) with per-domain anti-patterns.

None implements LASR's correlation-aware deception detection, evidence-scoped taint, or endpoint × identity × class frontier with verdicts. Treat each as a donor for one layer.

## 2. Bucket comparison

Legend: **strong** = concrete code or design worth reimplementing; **thin** = narrative or partial; **absent** = not found in scan.

| Bucket (LASR phase) | Cairn | redcat | Plumb |
|---|---|---|---|
| (a) WAF/canary fingerprinting + blocking vs passive (P5) | Absent. Engine is domain-free; no signal layer. | **Thin as code, strong as knowledge:** vendor/behavior material lives in the WAF library skill and references (vendor fingerprint table, threshold/scope tests, `BLOCKED ≠ SECURE`, `BLOCKED_BY_WAF` verdict in `library/evasion/waf-bypass--waf-evasion/SKILL.md:13-113`); no detector executes. | Absent. `waf` appears in expert-pack prose; no runtime classifier, vendor table, or passive/blocking split. |
| (b) WAF bypass/evasion (authorized testing) | Absent. Left to the worker's own tools. | **Strong knowledge playbook:** tiered escalation (body padding, encoding, case/comments, content-type, method override, chunked TE, HPP, header IP/UA, HTTP/2/H2C/path/rate-limit) plus TLS fingerprint, SNI/Host split, captcha, GraphQL WAF, headless-stealth references; no mutation engine. | Present as prose only; `bypass_tester` expert pack exists, no transport adaptation or pacing in the kernel. |
| (c) OWASP/CWE taxonomy mapping | Absent. `Fact` has description only; no class/severity/taxonomy fields. | **Partial/prose:** OWASP 2025 keyword map classifier skill (`library/methodology/vuln-classification--owasp-top10-classifier/SKILL.md:15-91`); CWE/OWASP mappings scattered in router descriptions. Router treats `cwe-\d+` as a hint keyword only. | **Knowledge-level only:** domain packs (`vuln_business_logic`, `vuln_code_exec`, …) with `applicability_matrix.md`; no finding-level deterministic label. |
| (d) Skills/knowledge-base design | Minimal. One CTF flag-submission skill; container bakes external repos at fixed paths. | **Strongest corpus design:** router → 1 router (max 2), BM25-lite ranker with synonyms/domain gate/cliff/v1 fallback (`skills/redcat/scripts/route.py`), tiering (`thin`…`elite`), `GAPS.tsv` (137 rows), `INDEX.rank.json`, `MANIFEST.tsv`/`LINKS.tsv`/`LICENSES.tsv` provenance. | **Strongest pack anatomy:** investigation protocol → applicability matrix → techniques → known misjudgments (`pitfalls/`) across 67 experts; per-product `pitfalls.md`/`constraints.md`; materialized KB from `content/`. |
| (e) P5 TTDA/deception/trust | Thin. Only structural separation: confirmed `Fact` vs unexecuted `Intent` vs external `Hint`; no taint/canary/deception logic. | Thin on detection; knowledge covers honeytokens/canaries/AD and cloud decoys (`methodology/deception-awareness--recognizing-deception/SKILL.md:28-177`). Strong at packaging trust (license status, link checks). | **Strong procedural trust, absent deception detection:** capability admission, action permits, audit citations for acceptance, artifact receipts, delivery machine checks + repair. No honeypot/canary. |
| (f) P6 code/context intelligence | Absent. No code parsing; context is graph snapshot. | Retrieval economics only (cluster-first, document-on-demand); no code graph. | **Code-oriented packs** (`code_restorer`, `api_extractor` with `framework_route_inventory.md`, `binary_exploit_architect`), inputs via `assigned_inputs.py`/`artifact_selection.py`; no AST/call-graph index evident. |
| (g) P7 autonomous runtime/orchestration | **Strongest dispatcher:** bootstrap → reason → explore, reason checkpoint dedupe, claim/heartbeat/atomic conclude, dual lease expiry, worker selection filters, startup health checks + heartbeat kill, two-phase conclude fallback, structured JSON validators, mock adapter. Single dispatcher assumed; graph-to-prompt path has no taint framing. | **Thin:** root state machine and budget rules are prompt text (`SKILL.md:213-264`); append-only ledger + SessionStart hook injects blackboard (`case_ledger.py`, `session_context.py`); no daemon/scheduler/containers. | **Strong governed runtime:** conductor loop with action fence (`workflow/conductor/loop.py`, `dialogue_action_fence.py`), leases with TTL+heartbeat+reaper (`kernel/lease.py:1-23`), deterministic injected `Clock`, delivery repair loops, metering module, read-only replayable trace (`service/execution_trace.py`). |
| (h) Other high-value | Protocol spec with hyperedge `from` facts; Hints outside graph; `container/` + dispatch YAML configs. | Independent verification protocol: benign twin, differential control, SURVIVES/DEMOTE/REVISE (`techniques/reporting.md:28-35`); evidence-role completeness (observation → reproduction → impact) and SHA-256 artifact binding; report gate with atomic publish and tail repair. | Pitfalls/known-misjudgments slot is distinctive; delivery repair (review is not one-shot); admission/permit vocabulary; trace dataset. |

## 3. Ranking of borrowable pieces for LASR

Ranked by direct value to planned LASR phases (P5–P7 and the gaps listed in `README.md:86-100`), effort to reimplement clean-room in Python, and fit with existing LASR components (`canary.py`, `pacing.py`, `taxonomy.py`, `frontier.py`, policy gate, append-only evidence store, single execution gate). All items are **design borrows**, not code copies.

| Rank | Piece | Source | LASR phase | Why / integration notes |
|---|---|---|---|---|
| 1 | **Two-level explicit routing + calibrated ranker + first-class gaps** | redcat `skills/redcat/scripts/route.py`, `SKILL.md:92-125`; `library/INDEX.tsv`, `GAPS.tsv`, `INDEX.rank.json` | P6 | LASR has BM25/RRF context retrieval; borrow the router-selects-router step (default 1, max 2), domain gate, `T_MIN` + score-cliff cut, and "no match → record gap, never force-fit". Add per-entry license status so unlicensed/AGPL content is never loaded as if clean. |
| 2 | **Append-only hypothesis ledger with evidence roles and report gate** | redcat `skills/redcat/scripts/case_ledger.py`, `techniques/reporting.md:28-35` | P5, P7 | Complements LASR's event store with per-hypothesis `disprove_if`, role-complete verdicts (observation/reproduction/impact), SHA-256 artifact binding, pre-report verification, atomic report publish, tail repair. Borrow the benign-twin/differential control protocol as a reviewer check. |
| 3 | **Reason checkpoint + claim/heartbeat/atomic-conclude protocol** | Cairn `cairn/src/cairn/dispatcher/scheduler/loop.py`, `routers/intents.py:74-147`, `server/services.py:222-257`, `runtime/heartbeat.py:88-123` | P7 | `README.md:96-98` explicitly lists "advanced multi-agent scheduling and recovery" as unshipped. Borrow: reason only when Fact/Hint count rises or open intents hit zero (prevents thrash); claim via heartbeat; conclude inserts Fact and closes Intent in one block; hard-fail heartbeat on 403/409, grace period for transient errors. |
| 4 | **Structured worker output validators + two-phase conclude fallback** | Cairn `cairn/src/cairn/dispatcher/contracts.py:62-170`, `tasks/common.py:145-228`; mock adapter `dispatch_mock.yaml` | P7 | On timeout or malformed output, switch the same session to a conclude prompt that may only emit a Fact; bootstrap disallows `complete` in conclude phase. Gives salvageable evidence without false completion, and the mock adapter enables hermetic loop tests without provider spend. |
| 5 | **WAF profiling fields and blocking-vs-passive verdict** | redcat `library/evasion/waf-bypass--waf-evasion/SKILL.md:13-113`; `library/methodology/waf-profiling-bypass--agent-waf-profiler/SKILL.md:1-76` | P5, P4/P7 | LASR `canary.py` already emits `canary.detected`; borrow the schema fields (vendor, detection signal, inspection scope, attempt table, inconsistencies) and the rule that a 403/429 is `BLOCKED_BY_WAF`, not "secure" or "not vulnerable". Keep LASR's advisory-only canary semantics; this content belongs in the knowledge layer, outside TTDA's no-evasion boundary. License limit (verified against `library/LICENSES.tsv`): the source WAF skills are upstream AGPL-3.0 (`razor-ai/openhunt`) or `no-license-file` (`H-mmer/pentest-agents`, `wgpsec/AboutSecurity`) — borrow field schema/verdict rule only, never the documents or tables. |
| 6 | **Tiered bypass decision tree as opt-in playbook** | redcat `library/evasion/waf-bypass--waf-evasion/references/waf-evasion-overview.md:3-239`, `vendor-specific-bypasses.md`; router summary `skills/redcat/techniques/web.md:120-133` | P4/P7 (authorized capability) | Map observation (403 on POST, keyword block, special-char block, 429, known vendor) → lowest-impact tier first; stop at policy budget; log every attempt. Keep LASR's pacer/token bucket/circuit breaker (`README.md:535-548`) authoritative instead of the reference's high-volume padding and header-spoofing defaults. |
| 7 | **Expert-pack anatomy with a known-misjudgments slot** | Plumb `backend/src/plumb/modules/knowledge/content/experts/*` (51 packs; `methodology/investigation_protocol.md` → `techniques/applicability_matrix.md` → `pitfalls/known_misjudgments.md`); per-product `pitfalls.md`/`constraints.md` | P6 | LASR playbooks lack a negative-knowledge slot. Borrow: applicability preconditions for selecting a technique and a per-domain "how experts characteristically go wrong" file. Fits LASR's `knowledge.py` index; license of Plumb is Apache-2.0, but rewrite prose rather than pasting. |
| 8 | **Deception-recognition checklist** | redcat `library/methodology/deception-awareness--recognizing-deception/SKILL.md:28-177` (upstream `trilwu/secskills`, MIT) | P5 | Complements `canary.py` with passive recognition: honeytokens/canary tokens, AD decoys, deceptive services, cloud decoys, provenance skepticism, "credential plausibility ≠ provenance", what to do with suspected bait. Feed as signal families, not confirmed deception on its own. |
| 9 | **Delivery machine checks + repair loop; audit citations for acceptance** | Plumb `backend/src/plumb/kernel/delivery_*`, `audit_citations.py`, `audit_acceptance.py`, `kernel/exit_gate.py` | P7 | LASR reviewer upholds/downgrades but does not feed findings back for repair. Borrow: failed machine checks route back for correction; acceptance requires citations. Keep LASR's evidence_quote/SHA-256 discipline as the source of truth. |
| 10 | **Lease TTL + heartbeat + reaper with injected clock; action fence** | Plumb `backend/src/plumb/kernel/lease.py:1-23`, `workflow/conductor/loop.py`, `service/dialogue_action_fence.py`, `service/execution_trace.py` | P7, P3 | Missed heartbeat freezes execution but never proves cleanup; only explicit recovery after confirmed cleanup releases/retries. Deterministic `ManualClock` testing. Fits LASR's resumable sessions; borrow the trace projection as a read-only replay view. |
| 11 | **Facts / Intents / Hints separation with hyperedge support** | Cairn `docs/specs/server-protocol.md:35-98`, `models.py` | P5, P6 | Keep operator hints outside the target-derived causal graph; allow an Intent to cite multiple supporting Facts; make Facts append-only. Clean fit for LASR's taint boundary — but add nonce/taint framing, which Cairn lacks (`prompts/default/explore.md:24-37`). |
| 12 | **Per-source license audit and pinned-commit provenance** | redcat `skills/redcat/scripts/audit_licenses.py`, `library/LICENSES.tsv`, `LINKS.tsv`, `MANIFEST.tsv`; `NOTICE.md` | P6, P8 | 113 audited upstream repos with status (`found`, `no-license-file`, `repository-error`) and detected license. LASR's single-manifest index lacks this; adopt before any corpus ingestion. |
| 13 | **Admission / permit vocabulary and metering module** | Plumb `backend/src/plumb/kernel/{admission,action_permit,capability_admission,capability_requests}.py`; `metering/` | P7, P4 | LASR has a single execution gate and usage accounting; borrow the capability-admission split and token/cost metering as separate modules if accounting grows beyond prompt telemetry. |
| 14 | **OWASP 2025 keyword map and applicability-matrix idea** | redcat `library/methodology/vuln-classification--owasp-top10-classifier/SKILL.md:15-91` (upstream Apache-2.0) | P5, P6 | Content inspiration for `taxonomy.py`; classification stays a deterministic LASR module, not a prompt. CWE mapping must be added structurally — none of the three has a finding→CWE engine. |
| 15 | **Route/index coherence tests** | redcat `skills/redcat/scripts/{verify_index,golden_rank,smoke,test_ledger_unmapped}.py` | P8 | Quality-gate pattern for LASR skill routing: index ↔ router table coherence, golden ranker cases, unmapped-evidence path. |

**Not borrowed as-is:** WAF-bypass claims as verified facts (untested in repo); redcat's auto-install-missing-tools and `--default-act` posture under ambiguity (`SKILL.md:192-200`, `51-66`) over LASR's policy gate; Cairn's raw graph-to-prompt serialization; Plumb's full kernel/port/contract architecture; AGPL code/prose pasted into Apache-2.0 LASR; no-license-file library skills.

## 4. Gaps none of the three fills (what LASR P5–P7 still builds)

Relative to `/home/amen/Downloads/opencodejb/LASR/README.md:86-100`:

1. **Full target-trust/deception assessment with correlation-aware honeypot detection/quarantine.** None of the three has an executable detector, evidence-linked `DeceptionSignal`, correlation-key dedup, 7-state trust machine, or held-out benchmark. redcat contributes checklist content; Plumb contributes fail-closed admission discipline; Cairn contributes only the Hint/Fact separation.
2. **Operator-credential protection.** No repo isolates operator cookies/tokens from target-influenced context or redacts secrets at the prompt boundary. Redcat only warns against real credentials in bug reports (`SECURITY.md`).
3. **Prompt-injection boundary for target-derived content.** Cairn passes graph YAML raw; redcat prompt text has no delimiter framing; Plumb relies on untrusted-input sanitization in prose. LASR's nonce framing/redaction remains the strongest of the set.
4. **Semantic multi-language CodeGraph.** Plumb's code-oriented expert packs assume artifacts as inputs but have no AST/call-graph index; Cairn has no code parsing; redcat has retrieval over prose. LASR P6 must come from P2's lexical frontends + a new analyzer.
5. **Typed OWASP/CWE/WSTG taxonomy enforcement on findings.** Only prose classifiers/keyword maps exist; LASR `taxonomy.py` has no donor for deterministic mapping.
6. **HTTPS interception for the recording proxy** and **complete runtime isolation/egress**: untouched by all three (Cairn's container is a permissive Kali image with optional `cap_add`; Plumb's kernel governs actions, not network egress).
7. **Combined multi-agent runtime:** Cairn has leases and claims but no evidence binding; Plumb has governance but planner/worker semantics differ; redcat has a state machine but no daemon. Any merge is LASR's own design.

## 5. License boundaries (summary)

Consolidated verified matrix across all scanned repos:
`_license-reuse-matrix.md`.

| Asset | License | Reuse rule for LASR (Apache-2.0) |
|---|---|---|
| Cairn engine code, prompts, docs | AGPL-3.0 (`LICENSE`) | Patterns only; clean-room reimplement in Python. Pasting triggers AGPL obligations on the combined/distributed work. |
| redcat router/gates/plugin glue and 2 local skills | MIT (`LICENSE:1-22`) | Safe to adapt with attribution; still record provenance. Local skills are `methodology/component-deep-dive--component-source-audit` and `recon-osint/dorking-and-archives--passive-intelligence-mining` (the two `library/` dirs absent from `MANIFEST.tsv`). |
| redcat `library/evasion/waf-bypass--waf-evasion/` | Upstream `razor-ai/openhunt`, **AGPL-3.0** (`LICENSES.tsv`) | Do not paste into Apache-2.0 files; rewrite the schema/decision tree independently or accept an AGPL boundary. |
| redcat `waf-profiling-bypass` and `waf-detection--wafw00f` skills | Upstream status `no-license-file` (`LICENSES.tsv`) | No redistribution right without upstream permission; legal review or independent rewrite only. |
| redcat `deception-awareness` | Upstream `trilwu/secskills`, MIT | Reuse with attribution; keep `NOTICE`. |
| redcat `owasp-top10-classifier` | Upstream `jaskaranhundal/usap-skills`, Apache-2.0 | Compatible with attribution; keep license text. |
| redcat library overall | 113 upstream repos: 33 `no-license-file`, 9 `repository-error`, 3 AGPL-3.0, 1 PolyForm-Noncommercial-1.0, rest permissive | Filter by `LICENSES.tsv` status = `found` + permissive license before any ingestion; track commit via `LINKS.tsv`. |
| Plumb code, expert packs, docs | Apache-2.0 (`LICENSE`) | Compatible with attribution; still rewrite pack prose rather than bulk-copying, and confirm whether `plumb/` or `backend/src/plumb/` is canonical. |

## 6. Scan limitations

- Static read-only review; no repo code, tests, builds, or services were run. Test counts are filename counts from the per-repo scans.
- Clones are shallow depth 1; line numbers refer to the commit SHAs in the table above.
- Cairn's `docs/` and JS frontend were skimmed; server store internals not deeply audited.
- redcat's 5,849 library Markdown files were not individually read; keyword totals for the full corpus were not produced, and license conclusions sample `LICENSES.tsv` rows.
- Plumb's kernel modules were inventoried and sampled by name/docstring; expert-pack conclusions rest on pack structure and sampled `vuln_*` packs, not all 473 Markdown files.
- "Absent" means not surfaced in the scan, not proven nonexistent.
