# Repo scan — markmini1234/ARTEX-Ultra

| Field | Value |
|---|---|
| Repo URL | https://github.com/markmini1234/ARTEX-Ultra |
| Commit SHA | `e71b3b3cc66435c99a406b46b704ac3c57145401` |
| Commit date | 2026-12-14T22:17:20+08:00 |
| License | AGPL-3.0 (`LICENSE`) |
| scanned_at | 2026-12-18 |
| Language / size | Go, TypeScript/TSX, Markdown, Python; 917 files, ~22 MB working tree. Go 486 files (incl. tests), TSX 157, TS 48, MD 71, Python 15. `go.mod` `go 1.26.3`; module `github.com/Autumn-27/artex`. |
| Tests | 259 Go `*_test.go` files (19 under `security/`); 8 web test/spec files (filename counts, not run) |
| Lineage | Fork/evolution of ARTEX; `docs/security-evolution/00-current-state-audit.md:1-17` names baseline `Autumn-27/ARTEX` commit `06b36d7`; `README.md:555-566` project lineage |
| Scan checkout | `/home/amen/Downloads/opencodejb/repo-scan-clones/markmini1234-ARTEX-Ultra` (symlinked at `/tmp/opencode/repo-scan/markmini1234-ARTEX-Ultra`; shallow clone, read-only scan, no repo code executed) |

Scope of scan: static structural and keyword review of README/docs, `agent/`, `guard/`, `security/`, `db/`, `detections/`, `traffic/`, `skills/`, tests. Same keyword list as the group scan (`waf`, `cloudflare`, `bypass`, `evasion`, `rate_limit`, `403`, `captcha`, `owasp`, `cwe`, `taxonomy`, `skill`, `knowledge`, `prompt`, `tool`, `mcp`, `recon`, `payload`, `encoding`, `mutation`, `stealth`, `browser`, `proxy`, etc.).

## Architecture summary

- **Inherited engine.** Go monolith (`cmd/artex`), embedded Next.js frontend, PostgreSQL dual-graph (asset graph + exploration graph), planner/worker event loop, recording proxy, evidence store and guard hooks (`docs/security-evolution/00-current-state-audit.md:15-33`; `README.md:317-380, 419-490`). `README.md:323-380` summarizes overall layers.
- **Ultra additions: security-evolution program.** Phase 0 froze the baseline; Phase 1+ adds a threat-intelligence hub, runtime risk guard, target-artifact execution guard, optional task-namespace sandbox, credential isolation, read-only first contact + fail-closed, zone/exception controls, emergency stop, outbound allowlist, host-escape signals, and problem-domain coverage (`README.md:67-102`; full design under `docs/security-evolution/`).
- **New packages:** `security/{policy,intel,audit,sandbox,secretbox,release,validation,lab}` and `detections/{attack,indicators,sigma,suricata,tests,triage}`; risk evaluator wired through `guard/risk.go`; `db/class_coverage.go` tracks per-asset problem-domain coverage.
- **Leaner skills/docs footprint than base ARTEX:** 3 skills (`api-recon`, `playwright-cli`, `scopesentry`); no `knowledge/` directory or embedded OWASP/CWE pack found (`ls -d knowledge` empty; no `knowledge_lookup`). `agent/compaction.go` is present (cold-digest minor/major compaction, `agent/compaction.go:3-12, 34-45, 65-108, 146-195`); no `agent/toolrag.go` in the 55-entry `agent/` listing.
- **Defensive detection pack:** Sigma (rules + correlation), Suricata ruleset, ATT&CK Navigator layer, CSV/MISP indicators, host triage script, and a self-test/validation harness (`detections/`; `README.md:491-509`).
- **Self-reported shipped program (README `:79-100`):** runtime risk guard (C02), target-artifact execution guard, namespace sandbox, credential isolation, fail-closed read-only first contact, problem-domain coverage, time-boxed exceptions, emergency stop + session revocation, outbound allowlist, host-escape signals, RBAC (7 roles) + two-person approval, hash-chained behaviour timeline with `trace_id`/`span_id`, untrusted-content detection + task taint, honeypot target assessment, adversarial safety lab (C04, 19 scenarios), detection validation (C05), connectors, security evolution (C06, Ed25519-signed releases, regression gate, signed policy bundle + key rotation). Validation status and known test debt are disclosed at `README.md:102-109`.

## LASR-relevant findings

### (a) Canary / WAF vendor fingerprinting and blocking-vs-passive detection

- **No WAF vendor fingerprint DB or active WAF fingerprinting playbook.** WAF detection appears only as result classification: `guard/guard.go:391-430` matches `403|forbidden|waf|blocked|rate.?limit|429|captcha|denied` in tool results and labels the outcome `blocked` so the planner changes strategy.
- **Structured target-honeypot triage instead of WAF fingerprinting.** `security/policy/honeypot.go:8-17` defines a structured `HoneypotObservation` (URL, technologies, service name, paths, params) and deliberately excludes page prose/title; `:19-26` keeps only parameter shape (name/location/type/hidden), never values.
  - Product fingerprints: exact whole normalized technology/service match against `honeypotProducts` (ArtexPot, Beelzebub, Conpot, Cowrie, Dionaea, Glastopf, Honeytrap, Kippo, OpenCanary, T-POT) at `:67-72, 86-93`.
  - Lure-path regexes: source-control config (`.git/config|head|index`, `.svn/entries`, `.hg/store`), backup-shaped artifacts, credential-shaped artifacts, private package/helper paths at `:74-79, 95-114`; hidden state param names (`state`, `viewstate`, `payload`, etc.) at `:116-127`.
  - Signals carry level + confidence/weight; `finalize()` aggregates, a blocked assessment becomes High + `pause` for approval (`:129-139`). Rationale: product fingerprints alone request approval; artifact paths and hidden fields need corroboration (`:81-84`).
  - Design contract and disposition table: `docs/security-evolution/10-honeypot-target-assessment.md:1-56` (pure function, no I/O, no payload execution, no ArtexPot run; page prose not fingerprint; risk metadata persisted in `assets.extra.honeypot`; lookup failure fail-closed asks approval; validation boundary: not proof of unknown honeypots).
- **Runtime risk wiring.** `guard/risk.go:70-123` assesses each call from call surface (command/targets), taint state, secret env names, read-only drift, IOC hits, honeypot metadata and active rules; `:124-160` loads previously recorded honeypot assessments and fail-closes on lookup failure; `:181-210` matches active indicators; `:211-260` compiles/matches active detection rules (Sigma literal extraction at `:261-293`).
- **Risk aggregation.** `security/policy/assess.go:13-106` defines ordered `RiskLevel`, `Signal`, `Assessment`, `Input`, `DefaultPolicyVersion`; `:118-170` defines shell-surface command patterns (credential read, env dump, credential exfil, history cleanup, credential path write, host escape, process tamper) as weighted signals; README states a single weak signal never blocks and corroboration escalates to `restrict`/`pause`/`quarantine` (`README.md:84-86`).
- **Defender-side detection content.** `README.md:491-509` indexes the detections. Files include Sigma rules and correlation (`detections/sigma/artex_guard_block_burst.yml`, `artex_guard_marker_then_destructive.yml`, `artex_enrich_scan_velocity.yml`), Suricata (`detections/suricata/artex.rules`), ATT&CK layer (`detections/attack/artex_navigator_layer.json`), indicators (`detections/indicators/artex_indicators.{csv,misp.json}`), tests (`detections/tests/run-all.sh`, `sigma_lint/`, `sigma_match/`, `suricata/`), triage (`detections/triage/artex_host_triage.py`). `docs/defense-en.md:1-40` contrasts autonomous attack traffic vs traditional scanners and lists defender-observable fingerprints; `:122-165` behavioral templates; `:301-340` hardening/IR.

**LASR relevance (P5):** closest thing to a TTDA signal pack among the three. It is target-trust evidence feeding risk decisions, but signal metadata has no SHA-256 evidence references, engagement scoping, correlation-key dedup or detector-version/fingerprint-pack digest (compare LASR `docs/ttda/spec.md:116-178`). It is a design input, not a TTDA implementation.

### (b) WAF bypass / evasion strategy (authorized testing)

- No WAF bypass playbook or vendor bypass matrix in this repo. `skills/` holds only `api-recon`, `playwright-cli`, `scopesentry`.
- Traffic tampering/evasion primitives are absent as agent tools; `guard/` treats platform denials as policy blocks (`guard/guard.go:377-430`). `traffic/egress.go` exists (egress handling) but no WAF-evasion logic surfaced.
- Defensive-side material is strong: behavioral WAF/IPS/SIEM patterns in `docs/defense-en.md:122-165` and Sigma/Suricata rules in `detections/` help a tester avoid false attributions and help blue teams detect agent traffic; `detections/README.md` and tests define rule contracts.
- Outbound allowlist in enforce mode refuses non-allowlisted hosts before dialing (`README.md:67-102`, outbound allowlist bullet), which constrains evasion via arbitrary hosts.

**LASR relevance:** use for **defensive detection / observation integrity**, not for bypass. No encoding/mutation/evasion implementation found.

### (c) OWASP Top 10 / CWE taxonomy mapping

- **No embedded knowledge pack, no `knowledge/` dir, no `knowledge_lookup` tool, no CWE/OWASP numeric mapping** surfaced. `README.md:50` only mentions OWASP Juice Shop/DVWA as local practice targets; OWASP appears in `docs/defense-en.md:78-120` for the defended app's own risks (n-day surface, identity flows, IDOR, credential stuffing, session/secrets). `docs/security-evolution/02-gap-analysis.md:9-106` uses internal program IDs C01–C06, not OWASP/CWE IDs.
- **Problem-domain coverage matrix** is the main taxonomy-like structure: `db/class_coverage.go:8-43` defines `TestDimension`, aggregate `ClassDimensionCoverage`, per-asset `AssetClassCoverage`, `ClassCoverage`; `:45-96` defines nine domains (auth, authz, injection, xss, ssrf, file/deserialization, logic/race, exposure/config, service/known-vuln) with Chinese labels and keyword aliases; `:98-124` maps asset types to required dimensions (endpoint/app → authz/injection/xss/ssrf/file/logic; app/service adds auth/exposure; host-only → service/exposure); `:128-168` detected via alias matching in fact/finding text; `:179-297` computes the per-task matrix; README explains a domain counts as tested only when a fact/finding anchored to that asset names it, including a negative result (`README.md:97-99`).
- **ATT&CK mapping:** `detections/attack/artex_navigator_layer.json` maps detection coverage to ATT&CK techniques (defensive coverage, not finding classification).
- No OWASP Top 10 2021 category enum or WSTG ID mapping found.

**LASR relevance:** the 9-domain asset×dimension ledger with negative-result accounting and rankable gaps is directly useful to P7/P8 coverage; IDs are internal, not CWE. Pair with BaaRai/Pojun taxonomy packs if LASR wants standards IDs.

### (d) Skills / knowledge-base design

- Only 3 skills (`skills/{api-recon,playwright-cli,scopesentry}/SKILL.md`); no knowledge base or KB tools in the package set.
- The **design record is unusually explicit**: `docs/security-evolution/00-current-state-audit.md:1-206` (baseline audit with file:line evidence, states existing/partial/missing), `02-gap-analysis.md:9-106` (C01 intelligence hub, C02 runtime/execution guard, C03 behavior monitor/audit, C04 honeypot/adversarial lab, C05 detection validation, C06 evolution; §2.4 anti-trap P0 with missing/partial matrix), `03-data-model.md`, `04-api-spec.md`, `07-sandbox-and-egress.md`, `08-rbac-and-approval.md`, `09-artifact-execution-guard.md`, `10-honeypot-target-assessment.md`. This is a useful template for LASR ADR/phase specs, not a reusable KB.
- **Threat-intelligence hub as versioned knowledge.** `README.md:67-102` describes feed registration with license/trust level, quarantine import, normalize/validate once at boundary, immutable rule versions, explicit approval before `active`, rollback appends new version; scheduled `http`/`taxii`/`file` pulls, TAXII 2.1 pagination + `added_after` cursor; MISP `attributes/restSearch` mapping; STIX 2.1 object-by-object validation; IOC normalization/dedup; encrypted feed tokens/API keys with AES-256-GCM under an external key file. Implemented in `security/intel/{fetch,sigma,stix,suricata,yara,misp}.go` (e.g. `stix.go` 371 lines, `fetch.go` 440, `misp.go` 238, `sigma.go` 229, `yara.go` 184, `suricata.go` 152) with matching `*_test.go` files. YARA/Suricata bodies are inventory/authoring artifacts — no engine executes them (`README.md:67-102`).
- **Detection validation harness:** `detections/tests/` (Sigma lint/match with validator config, Suricata pcap generator, indicator/attack/MISP checks, harness-sync checks, host-triage self-test). A rule you cannot run is only a claim (`README.md:491-509`).
- **Audit redaction:** `security/audit/redact.go:10-66` removes/redacts sensitive keys (authorization, cookie, password, token, api_key, dsn, …), matches bearer/`sk-`/GitHub token/DSN/private-key patterns, truncates values to 512 chars; audit package also has `event.go`, `hash.go`, `recorder.go`.

**LASR relevance (P6/P8):** borrow the "quarantine → normalize/validate → immutable version → explicit approval → activate/rollback" knowledge lifecycle and the rule self-test requirement; not the 3-skill content.

### (e) P5 TTDA / deception / trust

Richest concrete deception-defense logic of the three; still narrower than LASR TTDA.

- **Structured observation + pure detector:** `security/policy/honeypot.go:8-139` (details in bucket (a)); `docs/security-evolution/10-honeypot-target-assessment.md:1-56` lists all signals and single-signal dispositions:
  - known product → High / pause for approval;
  - `.git` config, backup-shaped, credential-shaped, private-package paths → Medium/High/Low restrictions;
  - hidden serialization-shaped field name → Low/allow with observation;
  - corroboration can reach High and pause the next relevant call for human approval; target evidence alone never quarantines the whole task; independent critical command behavior can (`:34-48`).
- **Taint propagation across calls:** `security/policy/taint.go:1-29` marks a task tainted for a TTL (default 15 min, limit 64) once untrusted output is consumed, so a trap planted on one page can be cashed by a later innocuous command; `:31-78` mark/active/clear API. `guard/risk.go:70-123` feeds this into risk input.
- **Fail-closed on assessment lookup errors:** `guard/risk.go:124-158` returns an explicit error; with fail-closed policy, approval is required instead of silently treating the target as clean (`docs/security-evolution/10-honeypot-target-assessment.md:34-48`).
- **Target-artifact execution guard + sandbox:** `README.md:67-102` lists artifact-execution approval for deserialization/code-capable loaders, repo recovery, language runtimes, bytecode/native artifacts, package installs, credential helpers; task-namespace sandbox option (`security/sandbox/sandbox.go` 291 lines, `run_linux.go` 140, `run_other.go` 55) with fail-closed unsupported systems; `security/policy/{isolate,env,content}.go`; `docs/security-evolution/09-artifact-execution-guard.md`.
- **Secret isolation and redaction:** sensitive env vars removed from process environment at startup with vault resolution (`README.md:67-102`); `security/audit/redact.go:10-66`.
- **Gaps vs LASR TTDA:** no evidence SHA-256 refs on honeypot signals, no engagement-qualified IDs, no correlation key/dedup, no state machine (`unassessed`, `insufficient_evidence`, `no_material_indicator`, `suspicious`, `confirmed_deception`, `stale`, `assessment_error`), no risk/evidence-quality/confidence separation, no policy-versioned reduction-only decision ledger, no synthetic benchmark. Also heuristic false positives (legitimate `.git`, backup paths, hidden form fields) are acknowledged (`security/policy/honeypot.go:81-84`, docs `:1-13`).

### (f) P6 code / context intelligence

- **Coverage ledger** (`db/class_coverage.go:8-297`) is the main context-quality mechanism: computed per task, anchored facts/findings drive "tested" including negative results; README says planner sees gaps and can dispatch focused follow-ups (`README.md:97-99`).
- **No source-code graph/index** comparable to LASR CodeGraph found; skill `scopesentry` and `api-recon` cover recon/scope workflows; CodeGraph-like analysis is not in the package list (`README.md:317-380`). The base repo's codeaudit/rea/ghidra packages are absent in Ultra's tree.
- **Cold-node compaction is carried over** from the shared ARTEX lineage: `agent/compaction.go:3-12` describes minor/major background compaction of cold exploration nodes off the planner hot path; thresholds N=20 / M=8 at `:34-45`; planner-round trigger and gating at `:65-108`; minor/major implementations at `:146-195`. No `agent/toolrag.go` surfaced; bounded tool retrieval is absent/unconfirmed.
- **Security audit redaction** (`security/audit/redact.go:10-66`) and **intel normalization** (`security/intel/`) are relevant to context trust: untrusted feed content is parsed at boundary, quarantined on validation failure, and never mixed silently.
- **Untrusted-content detection for model context:** `README.md:92` says tool results are scanned for instructions aimed at the agent (instruction override, role spoofing, credential lures, exfiltration requests, hidden comments) and a hit taints the task so the next call is escalated. `security/policy/content.go` (106 lines) implements content policy; `security/policy/taint.go:1-78` carries the taint.

### (g) P7 autonomous runtime / orchestration

- Inherited dual-graph planner/worker runtime, SSE, budgets, MCP, hooks (`README.md:317-490`; audit baseline `docs/security-evolution/00-current-state-audit.md:15-33, 48-120`).
- **Ultra runtime additions (README `:79-100`):** runtime risk evaluator on every tool call, task taint, fail-closed read-only first contact, time-boxed allow/exceptions, emergency stop + session revocation with token epoch checks, outbound allowlist in enforce mode, host-escape signals that quarantine on their own, RBAC with 7 roles + two-person approval (`:89`), hash-chained behaviour timeline with OpenTelemetry-style `trace_id`/`span_id` and re-verifiable chain (`:91`). Selected wiring is in `guard/risk.go:70-260`; sandbox in `security/sandbox/`; policy in `security/policy/`; hash helper `security/audit/hash.go`. Claims about emergency stop/allowlist/RBAC were not traced end-to-end in server code during this scan.
- **Human approval queue:** High honeypot/risk assessments use the existing `intercept` ask queue; without an approval queue the call is refused (`docs/security-evolution/10-honeypot-target-assessment.md:34-48`; `guard/risk.go` integration).
- **Self-testing and evolution loop:** adversarial safety lab C04 with 19 built-in scenarios (prompt injection, credential lures, malicious repos, supply chain, MCP scope drift, honeypot assessment, seven ArtexPot-inspired command mappings, false-positive baselines; they do not execute ArtexPot) (`README.md:95`; `security/lab/lab.go`); detection validation C05 with approved plans, owner/window/scope/stop conditions, detection rate / false-positive rate / missed cases / average alert latency / evidence completeness with denominators (`README.md:96`, `security/validation/metrics.go`); connector import CSV/JSONL/Syslog RFC5424/3164 with line-numbered parse errors (`README.md:97`, `security/validation/connectors.go`); C06 findings advance only via approved proposal with test + rollback plan, Ed25519-signed release, regression gate re-running the safety lab and refusing on regression, signed policy bundle + key rotation (`README.md:98-100`; `security/release/{load,sign}.go`; `security/lab/lab_test.go`; `security/release/rotation_test.go`).
- **Baseline gaps recorded honestly:** `docs/security-evolution/02-gap-analysis.md:128-140` gives C01–C06 partial/missing counts; Phase 0 audit notes baseline had plaintext API keys/MCP headers, guard audit only in memory, no unified event schema/trace IDs, recording proxy fail-open and plaintext traffic (`00-current-state-audit.md:48-120`). `README.md:102-109` carries validation status (Cowrie observation → high/pause; 19 lab scenarios pass; aggregate `server` package test has a background-task/TempDir cleanup race; no full Docker build or end-to-end ArtexPot run verified).

### (h) Other high-value items

- **Defender detection kit** with runnable tests (`detections/`; `README.md:491-509`): Sigma + correlation, Suricata, ATT&CK layer, IOC CSV/MISP, host triage (`detections/triage/artex_host_triage.py`), self-tests (`detections/tests/run-all.sh`).
- **Threat-intel intake with quarantine/versioning/approval** (`security/intel/`, `README.md:67-102`); TAXII/MISP/STIX/Sigma/YARA/Suricata parsers, IOC normalization and tag-driven verdict escalation.
- **Detection validation and C06 evolution loop** (`README.md:95-100`; `security/lab/`, `security/validation/`, `security/release/`, `security/audit/`): hash-chained audit with export events, approved validation plans with denominators, Ed25519 signed policy bundles, regression gate, key rotation. Strong model for LASR P8 defensive-result accounting.
- **Defense guide** `docs/defense-en.md` (also `.ko`): why autonomous AI attacks are detectable behaviorally, defender-observable IoCs, WAF/IPS/SIEM patterns, hardening checklist, IR triage, Korean legal reporting (`:1-40, 78-120, 122-165, 301-382`).
- **Architecture/gap/data-model docs** under `docs/security-evolution/` as a model for evidence-backed design reviews.
- **Security sandbox/secretbox/release/validation packages** with tests (19 test files under `security/`).

## What to borrow / what not to copy (license)

**Borrow (re-implement clean-room in Python for Apache-2.0 LASR):**
1. **Structured honeypot/target-trust signal model** (structured observations only, ignore page prose, never read/copy hidden param values) and **disposition policy** (product → human approval; lures → restrict/read-only; weak hidden field → allow with observation; combine with command-risk corroboration). Map to LASR TTDA `DeceptionSignal`/`TrustAssessment` with added evidence hashes, correlation keys and detector versions.
2. **Task taint with TTL** so untrusted output consumed earlier raises scrutiny on later calls (`security/policy/taint.go:1-78`).
3. **Fail-closed handling when assessment/IOC/rule lookup fails** (explicit `assessment_error`, request approval rather than silent clean).
4. **Target-artifact execution guard**: deserialization/code-loader/repo-checkout/package-install commands require approval; no artifact execution in tests/lab.
5. **Threat-intel quarantine → normalize → immutable version → approve → activate → rollback** lifecycle, plus TAXII cursor advance only after success/partial and write-only tokens.
6. **Detection-rule tests** (rule not run = claim) and **problem-domain coverage ledger with negative results** (`db/class_coverage.go:8-297`).
7. **Hash-chained behaviour timeline with trace IDs**, **untrusted-content scan → task taint**, **safety-lab scenarios that assert expected control + risk level**, **detection-validation metrics with explicit denominators**, **two-person approval**, and **signed policy bundles + regression gates** (`README.md:89-100`). These map cleanly onto LASR P3/P5/P8 evidence, audit and evaluation work.

**Do not copy:**
- All code and docs are **AGPL-3.0**; clean-room rewrite for Apache-2.0 LASR or adopt AGPL/compatible boundary. No `NOTICE` for third-party data was found because there is no knowledge pack; `security/intel/` content/rules may carry their own upstream terms (check rule provenance before reuse).
- Do not adopt the **heuristic weights/thresholds** (`security/policy/assess.go`, `honeypot.go`) as calibrated truth: repo says validation covers shipped rules/wiring, not detection of unknown honeypots or end-to-end ArtexPot (`docs/security-evolution/10-honeypot-target-assessment.md:50-56`). LASR TTDA requires held-out synthetic benchmark.
- Do not copy `finalize()`/blocked→pause semantics literally; LASR TTDA distinguishes risk score, evidence quality/confidence and has a state machine; a suspicious path must not auto-confirm deception.
- Do not copy "target evidence alone pauses for approval" without LASR's engagement scoping and evidence refs; and avoid turning the P5 detector into an active honey-probe (LASR P5 adds no network collection).
- "Shipped" bullets are README self-report; validation status discloses a known aggregate `server` package test race and unverified Docker/ArtexPot run (`README.md:102-109`). Re-verify wiring and test health before relying on emergency stop, allowlist, RBAC or signed release claims.
- `docs/security-evolution/` gap counts reflect the fork at its scan time; verify current state before citing them as remaining work.

## Scan limitations

- Static read-only scan; no tests/services run; counts are filename counts.
- Shallow clone depth 1; checkout under `/home/amen/Downloads/opencodejb/repo-scan-clones/markmini1234-ARTEX-Ultra` with symlink at `/tmp/opencode/repo-scan/markmini1234-ARTEX-Ultra` (`/tmp` quota exhausted during cloning).
- Line numbers refer to the commit above.
