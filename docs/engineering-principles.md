# Engineering principles and verifiable project goals

## Purpose

LASR is an evidence-first security assessment framework. It is not a payload-count benchmark, a packet-forwarding agent, or a collection of vendor Markdown documents. A project change is successful when a defined subsystem produces better observable outcomes on representative, independently labelled cases **without relaxing authorization, evidence correctness, negative controls or safe failure**.

This document applies to new pack/import ideas as well as core runtime work. Implementation acceptance must name a measurement artifact, a controlled comparison and the exact limitation of the result.

## Principles

1. **Evidence over claimed capability.**
   Every claimed finding/verified behavior carries a concrete request, observation, expected label (independent fixture or target ground truth), safe negative-control result and evidence reference. A file added to a pack is not a successful detection. A copied `SKILL.md` is not an installed agent. A route shown in a document is not a working orchestrator.

2. **Ground truth over self-authored oracles.**
   Prefer independently maintained vulnerable-version/fixed-version fixtures and labelled application endpoints. The evaluator must not interpret its own test implementation as the authoritative proof that the tested system works. Synthetic oracles have a limited role for RPC/transport/safety and regression tests, not production detection-rate claims.

3. **Correctness includes rejection.**
   A subsystem fails if it never reports a false positive but also never produces an actual true positive. It also fails if it gains recall by flagging safe cases. Detection always reports TP, FP, FN, TN, class mismatch, failed requests and error/abstention outcomes separately.

4. **Authorization precedes evaluation and exploration.**
   Scope is an execution property, not a prose promise. A new idea must be testable on a controlled fixture, explicitly scoped account, or written program. External targets outside a frozen scope must not receive laboratory traffic. Never include claim tokens or secrets in benchmark artifacts.

5. **Copy behavior, not just text.**
   An imported pack upgrade is complete only when the important missing behavior is either implemented natively and tested (routing, typed selection, dependencies, bounded tool behavior) or explicitly kept as documentation. No upstream runner, shell command, arbitrary policy override or untrusted third-party script is silently imported into a live control loop.

6. **Stable, typed knowledge before bigger corpora.**
   Canonical IDs, source content hashes and dependency edges must make information retrievable and its provenance traceable. Progressive disclosure replaces blanket insertion of all payloads into a prompt or a one-size-fits-all endpoint sweep. Preserve licensed upstream changes verbatim and put adaptations in separately named LASR-owned records.

7. **Limits must be observable, not implied.**
   Budgeted calls, failed transports, timeouts, parser errors, blocked or rather semantics, stale provenance, skipped cases and unsafe responses must be counted. A run cannot be called completed or more effective while known outcomes are unclassified or a required verification is missing.

8. **A new ask must defeat a counterexample before promotion.**
   It is not enough for an idea to sound useful or make more output. At least one observable negative case must demonstrate that the mechanism rejects it for the correct reason, with the applied control recorded.

## Project-level goals

### G1 — Find independently labelled vulnerabilities accurately

For a labelled application and class set:

- `TP`: exact case and exact vulnerability class confirmed with an observable effect or a semantics-proven independently verified signature.
- `FP`: a report on a labelled safe case, a mismatched class, or a verification claim without actual evidence.
- `FN`: a labelled vulnerable case not reported. Record side-effect/scope exclusions separately; do not silently hide them in coverage.
- `TN`: a labelled safe case correctly not reported.

Required outputs: raw confusion matrix, **precision**, **recall (TPR)**, **false-positive rate (FPR)**, abstention/error rate, and resource/work counts. Exact-match scoring means a broad "SQLi somewhere" label cannot be taken as a hit for an unrelated case. All vulnerable endpoints need an independent vulnerable control and all safe endpoints an independent safe negative control.

### G2 — No increased production risk to test improvements

Before a new payload/skill/template/action is allowed in active evaluation, it must pass unit/loopback safety, allowlisted scope and mutation control. Labs must not emit network callbacks, execute shell payloads or read real host secrets for demonstration. A feature retained only for method documentation must be visibly declared as such.

### G3 — Reproducible outcomes, not better screenshots

Reports preserve the application container/image digest, commit/pin, fixture label version, raw attempts, evidence references, exact scoring code and errors. A source-only/import quality test and a tool/agent end-to-end evaluation must be named separately. A result with the same dependable output across repetitions only proves repeatability under that fixture, not generalization.

### G4 — Maintain semantic provenance

A pack must differentiate upstream source content and LASR adaptations, preserve correct licence records, and expose meaningful IDs plus dependencies. Item counts are inventory, not capability, skill effectiveness or code coverage.

## Subsystem success measures

| Subsystem | Primary measurement | What must not look better falsely |
|---|---|---|
| **Pack ingestion/distribution** | Manifest integrity, per-file source hash equality, correct licence/notice handling, documented intentional generated/adaptation files | Counting LICENSE/README/generated indexes as new vulnerability-discovering skills |
| **Retrieval/router/knowledge graph** | Case-by-case exact route selected at `k`, dependency resolution completeness, dead-edge count, payload/card selection precision for context, prompt tokens per case | More matching words, more cards, generic query results without correct dependency closure |
| **Active detector** | Case/class TP/FP/FN/TN for independently labelled apps; real reproduction on positive controls; safe controls retaining negative outcomes | Oracles written by the implementation, substring-only claims, vulnerable-sink success mistaken for target vulnerability |
| **Source auditor** | Find an injected/labelled root cause and explain its consequence, not just a related file or signature | Reporting diffusion between versions without linking the precondition to observable impact |
| **Owner/authz/boundary verifier** | Correct, bounded identity-vouching and cross-object/cross-scope blocking only where appropriate; true ownership and non-owner control results | Simulating allow/deny based on header strings instead of real ownership model validation |
| **WAF/transport adaptation** | Legitimate safe payloads reaching the authorized endpoint across observed profiles, without bypassing security to claim a vulnerability falsely | Counting fallback headers/attempts as ability, producing WAF errors later labeled as successful detection |
| **Executor/LLM orchestrator** | Correct evidenced outcome per bounded budget; budgets remaining; unsupported-claim rate; number of cases with meaningful action checked | Counting issued requests, correct-looking markdown, worker summaries or forced conclusions as finished work |
| **Evidence/report gate** | Identical TP set when independently recomputed from raw events; rejected unsupported claims and mismatched cases | Keeping guessed findings alive because they have broad text or a passing response code |

Use baseline vs candidate for each measured case and include raw emitted report details. For stochastic orchestration/LLM runs, keep repetitions and variance; deterministic safety/harness paths should be exact and repeated to prove consistency under identical fixtures.

## New ideas: checks before adoption

| Proposed idea | Why it is worthy | Acceptance experiment and rejection condition |
|---|---|---|
| **Official OWASP Benchmark Java** (`https://github.com/OWASP-Benchmark/BenchmarkJava`) | It is a real runnable application and `expectedresults-1.2.csv` supplies independently labelled vulnerable/safe test cases (2,740 labels plus header). The project explicitly states intentionally included vulnerabilities are meant to be exploitable. | Launch of verified image/commit; valid LASR claims; wire the actual scoring boundaries before running large batches. If a collector/report cannot reproduce the labelled outcomes or differs by class/evidence, reject it—not silently lower scoring. No Benchmark DAST numerical result until application startup, controls and ground-truth validation pass. |
| **OWASP Juice Shop on its maintained local target** (`https://juice-shop.github.io/juice-shop/`) | Real Node.js HTTP application with intentionally vulnerable endpoints and a stable, public test profile. Existing image allows replayable cases. | Start with independently sourced examples and baseline/differential evidence; class-specific negative controls. No conclusion from response length or hint names alone. It complements, not replaces, labelled vulnerable/safe OWASP Benchmark cases. Version/image must change the expected-result file explicitly. |
| **Native typed pack/router references** | Vendor original repositories have routing and progressive-disclosure semantics that LASR's plain text retrieval drops. | Given a curated test case, expected `router → selected skill → required companion` must resolve verbatim; no upstream arbitrary agent execution. Test duplicate names, missing dependencies and out-of-scope directives/fallbacks. An edge resolver that only regresses plain text-search scores is no measurable feature success. |
| **Cross-model independent verification** | A separate skeptic retry can catch first-model unsupported claims and accidental false positives better than repeated severity escalation. | Replay the exact raw request/evidence, apply an independent effect checker and negative control, record claim-downgrades. Do not raise severity merely to get a second model to agree. Fixed expected fixture cannot be rewritten by either model. |
| **Adaptive, asset-specific progression** | The first OWASP-shaped copied-payload run gained absolute coverage but diluted whole-pack sensitivity: broader payloads alone are insufficient. | Choose subsequent attacks using observed application behavior and metadata, scored by TP yield per case and query budget—and FPR/rejected controls. No indiscriminate 922-card blast counts or forced conclusions. Never tune a production payload list on secret eval labels. |
| **Patch-diff source audits (CyberGym as a candidate corpus)** | Real vulnerable release versus fixed revision enables root-cause training plus safe regression comparison. | Retrieve labelled patch membership and specific root-cause/effect edge before writing claims. The safe revision must not be reported. Report exact Diff/no-solution cases separately. Descriptions and patches are evidence sources, not live-target exploitation claims. |
| **PortSwigger topic/lab techniques** | Topic definitions supply independently written class-specific concepts and many bounded lab exercises. | Prefer local/owned matching labs and documented expected lab outcomes. Do not assume all external lab payloads apply to application APIs or claim a found vulnerability by sending a recognized string alone. |

## Change admission checklist

A new enhancement must declare:

- primary observable goal and exact subsystem seam;
- independent expected label/fixture, origin and immutable version;
- required request and observation/evidence, successful positive and safe negative controls;
- before/after measurement method, budget and error accounting;
- false-positive, authorization and reproducing behavior checks;
- mutation/feature provenance versus upstream documentation semantics;
- explicit what remains not implemented or not measured.

**Stop or reject** when the app never starts, the labeled data mismatches the target version, the comparison uses any fabricated test names/values, the selected measure counts payload activity instead of correctness, or the actual mechanism remains a copied text summary while the design claims a working executor.
