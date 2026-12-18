# Repo scan — BaaRai/ARTEX

| Field | Value |
|---|---|
| Repo URL | https://github.com/BaaRai/ARTEX |
| Commit SHA | `9c5069c6534391fd9ee656457cd8d53c6e9aa185` |
| Commit date | 2026-12-17T05:30:33+01:00 |
| License | AGPL-3.0 (`LICENSE`) |
| scanned_at | 2026-12-18 |
| Language / size | Go, TypeScript/TSX, Markdown, Python; 2,136 files, ~32 MB working tree. Go 1,426 files (incl. tests), TSX 159, TS 127, MD 89, Python 39. `go.mod` `go 1.26.11`; module `github.com/Autumn-27/artex`; Next.js 16 / React 19 per `docs/ARCHITECTURE.md:25-48`. |
| Tests | 915 Go `*_test.go` files; 72 web test/spec files (counted by filename; not run) |
| Scan checkout | `/home/amen/Downloads/opencodejb/repo-scan-clones/BaaRai-ARTEX` (symlinked at `/tmp/opencode/repo-scan/BaaRai-ARTEX`; shallow clone, read-only scan, no repo code executed) |

Scope of scan: static structural and keyword review of README/docs, Go packages, `skills/`, `knowledge/`, proxy/guard/egress code, scripts and tests. Search terms included `waf, firewall, cloudflare, bypass, evasion, rate_limit, 403, captcha, owasp, cwe, taxonomy, skill, knowledge, prompt, tool, mcp, recon, payload, encoding, mutation, stealth, browser, proxy`.

## Architecture summary

- **Single Go binary + embedded Next.js UI + PostgreSQL.** Package map and process entry points in `docs/ARCHITECTURE.md:25-48`; the frontend is embedded with `-tags embedui` (`docs/ARCHITECTURE.md:44-48`).
- **Dual-graph state.** Global asset graph (`companies`, `company_scope`, `assets`, `task_scope`) and per-task exploration graph (`goal / intent / fact / finding / hint` plus edges); anchors tie exploration nodes to assets (`docs/ARCHITECTURE.md:8-23`, `README.md:146-180`).
- **Event-driven planner/worker loop.** Graph-change debounce wakes the planner; the planner dispatches intents to the frontier; workers claim one intent each and write facts/findings back; `prove_goal` closes the task. The planner keeps a per-task todolist across wake-ups and workers can search each other's traces (`README.md:181-231`; `docs/ARCHITECTURE.md:49-75`).
- **Execution and trust surfaces.** Recording MITM proxy (`traffic/`), evidence snapshots (`evidence/`), approval/rule gate (`intercept/`, `guard/`), egress noise governor (`egress/`), LLM provider pool/recorder (`llmpool/`, `llmrec/`), MCP client (`mcphttp/`), skills dir (`skills/`), AES-256-GCM sealed secrets, dial-time target pins and untrusted-output boundary (`docs/ARCHITECTURE.md:25-48, 101-120`).
- **Operator controls.** Per-task/per-intent pause, cancel, kill, steer, delete barrier and quiet mode (`docs/ARCHITECTURE.md:88-100`).
- **Extensibility.** 17 `skills/*/SKILL.md` packs (counted) and a small embedded taxonomy pack (`knowledge/`). No dedicated WAF fingerprint database or honeypot detector package was found.

## LASR-relevant findings

### (a) Canary / WAF vendor fingerprinting and blocking-vs-passive detection

Defined: WAF is treated as an **external symptom to classify and corroborate**, not a vendor fingerprinting engine.

- **Platform block vs target WAF.** `guard/guard.go:383-414` frames intercept blocks as ARTEX platform-governance decisions so the model does not try to "bypass" them as if they were target WAF/403s. `guard/guard.go:440-465` matches tool results with `\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b` and classifies calls as `blocked` / `error` / `ok` (`Attributions` at `:467-473`) so the planner can change strategy instead of giving up.
- **WAF/conservative triage without trusting UA.** `docs/scanner-user-agent.md:47-53` requires the SOC/IR to check timestamp, host, method, path, source IP, WAF action/rule/request ID, and states explicitly that the User-Agent is self-declared metadata and a matching header is not proof. `docs/scanner-user-agent.md:61-83` is a synthetic tabletop showing UA-only filtering's false positives/negatives; `:85-112` covers offline reconciliation and a Phase 2 proposal for proxy attribution.
- **Conflict-preserving reconciliation.** `scripts/assessment_waf_check.py:149-256` joins an approved run record against receiver WAF events and separates `corroborated`, `candidate`, `outside`, `unmatched`, `unresolved`; it refuses to call a UA-only hit corroborated, surfaces duplicate IDs / conflicting activity as unresolved, and only accepts a unique request-ID + source + origin + time + activity match. It requires an exact HTTP(S) origin, source, UTC window and approved requests (`:149-166`).
- **Passive/active recon modes.** `skills/bbot-recon/SKILL.md:3` gates bbot under program policy; `:21-26` mandates Mode P (passive, zero-touch) when scanners are banned; `:54-60` lists loud modules including `waf_bypass` and `bypass403` as explicit-permission only; `:74-92` caps rate/spider and applies `--exclude-cdn`.
- **Checkpoint detection and pacing.** `egress/checkpoint.go:24-70` recognizes bot-checkpoint markers on 403/429/503 responses; `egress/egress.go:39-51` defines per-host RPS, burst, jitter, concurrency caps and 429/503 backoff, with `acquire`/`reserve`/`backoff` at `:221-275`.
- **Canary/determinism discipline (procedural).** `docs/external-surface-methodology.md:125-138` says a canary anomaly whose clean control also flips is LB-pool drift, requires >=10 probe repeats plus >=5 clean controls, and records what was not fuzzed; `:150-170` limits verdicts to PROVEN / PRESUMED / UNREACHABLE / NOT FOUND and separates "control held" from "held back".
- **No WAF vendor table.** No file in the scan maps Cloudflare/AWS WAF/Imperva/etc. fingerprints or bypasses; `waf_bypass`/`bypass403` are delegated to bbot modules. `knowledge/data/wstg.json` contains WSTG WAF-related test entries (keyword hit) but no custom WAF logic.

**LASR relevance (P5):** borrow the corroboration model and blocker attribution, not UA-based identification. The offline reconcile verdict set is a useful check on LASR's auth/WAF canary and observation-integrity logic.

### (b) WAF bypass / evasion strategy (authorized testing)

- No in-repo evasion playbook beyond bbot's delegated modules. Evasion-like traffic changes are **operator-configured capture-proxy rewrites**: `docs/traffic-rewrite-rules.md:1-95` documents request/response matchers and actions (method, path/query, headers, body, status), explicit fail-open behavior (`:10-12`), atomic per-rule application and body/size/encoding skips (`:76-95`); rules are created disabled, carry provenance/counters and can be opted into per replay (`:1-8, 152-243`).
- **Constrained tamper hooks.** `docs/traffic-tamper-hooks.md:1-95` describes opt-in, operator-only Go-subset hooks that run after declarative rewrites, fail open with field-level trace on error, are sealed at rest, and are bounded (25 ms/hook, 100 ms/phase, 100k steps, 4 MiB, 1 MiB bodies). Kill switch and created-disabled defaults are at `:5-12`.
- **Scan policy gates.** `skills/nuclei-scan/SKILL.md:20-35`: honor scanner bans and rate limits (do not run nuclei if a scanner ban or unhonorable rate limit exists), use safe profile, require explicit written permission for loud/invasive options, never update templates in-scan. `:84-115` requires ingestion of jsonl via `ingest_scan_output` rather than raw context, treats a match as a lead, and calls out false positives behind 401/403 and version banners.
- **Honesty mechanics.** `docs/external-surface-methodology.md:1-29` sets authorized-scope rules; `:171-183` covers mid-window estate changes; `:125-138` framing/desync canary controls.

**LASR relevance:** useful for a separate authorized-testing playbook and for evidence warnings; TTDA itself stays passive/read-only per LASR `docs/ttda/spec.md:1-34`.

### (c) OWASP Top 10 / CWE taxonomy mapping

- **Embedded, versioned taxonomy pack.** `knowledge/README.md:1-22` lists MITRE ATT&CK Enterprise (706 entries), OWASP WSTG (133), MITRE CWE (956); each entry has id, name, category, short description, `truncated` flag, canonical URL. It is embedded in the binary for planner/worker citation.
- **Provenance and licenses are separated from AGPL.** `knowledge/README.md:24-39` and `knowledge/NOTICE` record per-source licenses: ATT&CK Terms of Use, WSTG CC-BY-SA-4.0 (descriptions shortened), CWE Terms of Use, plus retrieval date, source SHA-256 and entry count in `knowledge/data/sources.json`; generator `scripts/knowledge/build.py`; license texts under `knowledge/licenses/`.
- **Read-only lookup.** `knowledge/knowledge.go:150-218` implements `Search(source, query, limit)` over the embedded data, match/citation semantics; `knowledge/README.md:50-63` says `knowledge_lookup` takes `source`, `query`, optional `limit` (default 5, max 20), never uses the network, and is "not a training corpus, not a fine-tuning dataset, not a RAG dump."
- **No OWASP Top 10 category enum and no automatic finding→CWE/WSTG mapping** surfaced; the pack is a reference vocabulary for planning/citation, not an enforced coverage ledger.

**LASR relevance (P5/P6):** strong model for a pinned, license-attributed, read-only taxonomy pack usable by the context compiler. Do not assume it provides detection coverage.

### (d) Skills / knowledge-base design

- 17 skills (`skills/*/SKILL.md`), loaded from `SkillDir()` (`docs/ARCHITECTURE.md:40-48`), including gated `bbot-recon` and `nuclei-scan`, evidence-first `finding-evidence`, white-box `codeaudit`, MCP-backed `gsc-sast`, `patch-diff`, `third-party-code-review`.
- **White-box procedures are explicit and falsifiable.** `skills/codeaudit/SKILL.md:6-66`: production-code-only scope, input inventory/partitioning, forward hunt per vulnerability class, three gates, adversarial verification, PoC with measured impact, sweep/count cross-check, recording.
- **Bounded tool context (Tool RAG).** `agent/toolrag.go:22-36` defines `ARTEX_TOOL_RAG_TOPK` (default k); `:48-77` keeps core/harness/deferred tools plus top-k scored tools; `:106-146` BM25 scoring (`k1=1.2, b=0.75`); `:158-169` keeps `Skill` and named tools.
- **Compaction is off the planner hot path.** `agent/compaction.go:9-30` describes background minor/major cold-node compression into digests; thresholds at `:43-58`; planner round trigger at `:103-145`; minor/major at `:209-290`.
- **Adversarial self-check discipline.** `agent/promptcatalog.go:46-50` (portfolio of routes, drive a route through, adversarial self-check, falsification as valuable as confirmation), `:63-79` (fact source labels, confirmed-finding threshold, five-axis disproof gate, elimination evidence).
- **External-surface methodology.** `docs/external-surface-methodology.md` headings `:12-183` cover scope, enumeration, scanner-failure discipline, layer attribution/error classes, protocol fingerprints, framing/desync batteries, credential discipline, verdict vocabulary, mid-window change.

**LASR relevance (P6):** copy the *design* of capped tool retrieval, deferred/kept sets, off-hot-path evidence-safe compaction, and source-labeled facts; the prose itself is AGPL.

### (e) P5 TTDA / deception / trust

No structured honeypot/deception detector, target-trust score, or decoy/canary interaction subsystem was found. Closest trust primitives:

- **Untrusted tool output boundary.** `docs/ARCHITECTURE.md:101-110` documents Norma's nonce-tagged markers around tool results (on by default, disabled by `ARTEX_UNTRUSTED_BOUNDARY=0`; `agent/untrusted_boundary.go:8-25`); ADR-001 at `docs/ARCHITECTURE.md:111-120`.
- **Scope/target trust at dial time.** Target gate + `PinnedDialer` + `RedirectCheck`: DNS is re-resolved at dial time and a directly-dialing client connects only to compared addresses; proxied traffic is checked by name only (`docs/ARCHITECTURE.md:95-100, 101-110`).
- **Platform-vs-target block attribution** (`guard/guard.go:383-414, 440-466`).
- **Evidence corroboration before attribution** (`docs/scanner-user-agent.md:47-53, 85-112`; `scripts/assessment_waf_check.py:149-256`).
- **Procedural deception-adjacent discipline:** canary clean controls and verdict vocabulary (`docs/external-surface-methodology.md:125-170`); framing/desync and "scanner hit is a hypothesis" (`README.md` feature/trust wording via prompts at `agent/promptcatalog.go:63-79`).

**LASR P5 mapping:** borrow nonce-bounded untrusted data, corroboration-backed attribution, dial-time scope pins, and the explicit verdict/uncertainty vocabulary. Missing versus LASR TTDA: evidence-hash-linked `DeceptionSignal`, correlation-aware aggregation, trust states, deterministic policy decisions, fail-closed assessment error, benchmark. Do not treat absence of a signal as safety.

### (f) P6 code / context intelligence

- Tool RAG and compaction cited above (`agent/toolrag.go`, `agent/compaction.go`); `docs/context-telemetry.md` exists for context telemetry (not audited line-by-line).
- White-box analysis methodology: `skills/codeaudit/SKILL.md:6-66`; `skills/gsc-sast/SKILL.md:1-12` (GSC MCP for SAST/SCA/secrets, scannable roots gated by `GSC_ALLOWED_ROOTS`, repo-only paths).
- Error-class/layer attribution: `docs/external-surface-methodology.md:69-87` separates layer attribution from wrong verdicts; plus source-disclosure reasoning at `:120-130`.
- Cross-identity diff: `traffic/identity_diff.go:21-23` bounds (1 MiB body, 20 fields, depth 6, 16-item array sample); `:55-110` compares two captures including request equality and body handling; tool `diff_identity` at `:297-300`.
- Traffic rewrite/tamper provenance: `docs/traffic-rewrite-rules.md:1-8, 152-243`; `docs/traffic-tamper-hooks.md:1-95`.
- No source-code graph/index package comparable to LASR CodeGraph surfaced in the package map (`docs/ARCHITECTURE.md:25-48`).

### (g) P7 autonomous runtime / orchestration

- **Dual-graph planner/worker engine** (`README.md:146-231`; `docs/ARCHITECTURE.md:49-75`): event-driven debounce, frontier intents, CAS-style claim not verified line-by-line here, per-step activity writeback, planner todolist across wake-ups, shared worker trace search.
- **Reliability controls:** named cancel causes, per-intent pause/cancel, steer queue drained before next tool call, atomic delete barrier, quiet mode (`docs/ARCHITECTURE.md:88-100`).
- **Egress governor:** per-host token bucket, jitter, caps, backoff (`egress/egress.go:39-51, 221-275`); bot-checkpoint classification (`egress/checkpoint.go:24-70`).
- **Trust and approval wiring:** hooks in `guard/` + `intercept/`; every decision records approver/source; turbo decisions record actor and no approver (`docs/ARCHITECTURE.md:101-110`).
- **Operational surfaces:** `llmpool`/`llmrec`, `sidequestion`, traffic retention preserving evidence snapshots (`docs/ARCHITECTURE.md:77-86`), task archives v2 (`docs/traffic-rewrite-rules.md:244-260`).
- **Tests:** 915 Go test files and 72 web tests counted; local verification entrypoint `scripts/verify.sh` (`docs/ARCHITECTURE.md:121-126`).

### (h) Other high-value items

- **Offline WAF reconciliation with examples and tests:** `scripts/assessment_waf_check.py:149-256, 427-454`; fixtures/docs at `docs/examples/assessment-run.json`, `docs/examples/assessment-waf-events.json`; tests at `scripts/test_assessment_waf_check.py`.
- **Evidence plane:** traffic snapshots linked to findings (`traffic/evidence.go`, `db/finding_traffic*.go`), retention sweep keeps evidence snapshots (`docs/ARCHITECTURE.md:77-86`), `docs/vulnerability-traffic-evidence.md`.
- **Constrained tamper-hook VM security model:** sealed at rest, operator-only, disabled by default, per-hook timeout/step/memory limits, field-level diff trace (`docs/traffic-tamper-hooks.md:1-95`) — good reference for bounded operator middleware in LASR, while noting it fails open.
- **Field methodology:** `docs/external-surface-methodology.md:12-183`; `docs/scanner-user-agent.md:61-83` false-positive table.
- **Keyword coverage note:** `waf/cloudflare/modsecurity` hits are concentrated in `guard/guard.go`, `scripts/assessment_waf_check.py`, `docs/scanner-user-agent.md`, `skills/{bbot-recon,nuclei-scan}/SKILL.md`, plus `knowledge/data/{wstg,attack}.json`; `owasp/cwe/taxonomy` in `knowledge/` and `skills/ai-app-security/SKILL.md`; `honeypot/canary` hits are mostly docs/tests (e.g. `docs/external-surface-methodology.md`, `docs/sandbox-runtime-evaluation.md`) rather than a detector.

## What to borrow / what not to copy (license)

**Borrow (re-implement clean-room in Python for Apache-2.0 LASR):**
1. The **verdict model and conflict preservation** from `assessment_waf_check.py`: corroborated only when independent request-ID + source + scope + time + activity match; duplicates/conflicts unresolved; never infer authorization from a header.
2. **Platform-block framing** and the `reported-block` classification hook (`guard/guard.go:383-466`) to prevent an agent treating policy denials as WAF obstacles.
3. **Untrusted-output boundary** design (per-run nonce, explicit data-vs-instruction separation) and dial-time scope pins with proxy name-only caveat.
4. **Read-only, version-pinned taxonomy pack** with per-source license/provenance/digest metadata and a capped lookup API; no network at runtime.
5. **Bounded tool retrieval** (core keep-set + top-k lexical scoring) and **off-hot-path evidence-safe compaction** as P6 design inputs.
6. **External-vs-internal blocker honesty** and four-verdict vocabulary (PROVEN/PRESUMED/UNREACHABLE/NOT FOUND) for P5/P8 reports.

**Do not copy:**
- All ARTEX Go/TS code, docs and `SKILL.md` text are **AGPL-3.0**. Pasting into Apache-2.0 LASR makes the combined work AGPL-3.0 (and AGPL §13 remote-network obligations may apply); clean-room rewrite or explicit AGPL adoption/dual-module boundary first.
- `knowledge/data/*` are **not** AGPL: ATT&CK Terms of Use, WSTG CC-BY-SA-4.0 (with shortening/attribution), CWE Terms of Use. Reuse only with `NOTICE`/license texts and required attribution; WSTG share-alike applies to adapted data.
- `github.com/Autumn-27/norma` is a core external dependency with its own license (not vendored in the clone); verify before depending on it.
- Do not copy the **fail-open** rewrite/tamper behavior as a security control; it is an operator convenience by design (`docs/traffic-rewrite-rules.md:10-12`). LASR's policy gate should stay fail-closed.
- Do not infer "WAF vendor detection" from this repo: it has none; bbot module names are not implementation.

## Scan limitations

- Static read-only review only; no tests or services were run. Test counts are filename counts.
- Shallow clone depth 1; the scan checkout lives under `/home/amen/Downloads/opencodejb/repo-scan-clones/BaaRai-ARTEX` with a symlink at `/tmp/opencode/repo-scan/BaaRai-ARTEX` (the `/tmp` tmpfs quota was exhausted during cloning).
- Line numbers refer to the commit above.
