# Repo scan — aels/redcat

| Field | Value |
|---|---|
| Repo URL | https://github.com/aels/redcat |
| Commit SHA | `d3008151d627438e0bb7f479ad8903949f1c6b21` |
| Commit date | 2026-12-16T12:43:11+03:00 |
| License | MIT for integration glue (router scripts, gates, technique routers, plugin packaging — `LICENSE`); aggregated library content carries **per-source upstream licenses** tracked in `library/LICENSES.tsv` |
| scanned_at | 2026-12-18 |
| Language / size | Markdown-dominant; 9,301 files, ~159 MB working tree. Markdown 5,849 (+343 `.MD`), Python 821, JSON 678, shell 416, PNG 215. |
| Tests | Router/gate test scripts under `skills/redcat/` (counted by filename; not run) |
| Scan checkout | `/home/amen/Downloads/opencodejb/repo-scan-clones/redcat` (shallow clone, read-only scan, no repo code executed) |

Scope of scan: static structural review of `library/` (topic tree, `INDEX.tsv`, `LICENSES.tsv`, `GAPS.tsv`, manifests), `skills/redcat/` router entry, `hooks/`, README/NOTICE; targeted keyword probes (`waf, canary, owasp, cwe`) inside the evasion/web-relevant clusters rather than a full-corpus sweep (5,849 Markdown files).

## Architecture summary

- **A hypothesis-driven technique library, packaged as one routed skill.** `skills/redcat/` is the single entry skill (router scripts + gates in Python/shell); the payload is `library/` — thousands of technique documents organized by category directories (`ad-attacks`, `ai-llm-redteam`, `cloud-attacks`, `cred-access`, `cryptography`, `evasion`, `exfiltration`, `exploit-dev`, `iot-hardware`, `lateral-movement`, `methodology`, `mobile`, `network-exploit`, …).
- **Manifest-driven corpus.** `library/INDEX.tsv` maps each router file to category/cluster/collection/tier/file-count/description/upstream repo; `INDEX.rank.json` provides ranked machine-readable form; `MANIFEST.tsv`/`LINKS.tsv` track collection membership (and dead links); `GAPS.tsv` (137 rows) records known coverage gaps explicitly.
- **Provenance-tracked aggregation.** `LICENSES.tsv` records per-upstream-repo `detected_license` + `status` (`found`, `no-license-file`, …) with upstream license-file paths — aggregation with a license audit trail, not bulk copy-blindness.
- **Routing model.** Technique clusters are named by ATT&CK-ish IDs and slugs (`account-persistence--t1136.002_domain-account`, `401-403-access-bypass--401-403-bypass-techniques` under `evasion/`); tiers (`thin`…`elite`) mark depth. The router selects clusters by hypothesis rather than exposing the whole corpus.

## LASR-relevant findings

### (a) Canary / WAF vendor fingerprinting and blocking-vs-passive detection

No runtime canary/fingerprinting engine — redcat is a knowledge corpus + router, not a fetch layer. Web-relevant technique clusters exist (`evasion/401-403-access-bypass--401-403-bypass-techniques`) but as *documents for an operator/agent to apply*, with no passive vendor-identification table or blocking-vs-passive semantics. LASR's canary remains the only detection mechanism among the scanned repos besides Decepticon's profiles.

### (b) WAF bypass / evasion strategy (authorized testing)

Present as technique *content*: the `evasion/` category includes 401/403 access-bypass, 2FA-bypass, AMSI/EDR evasion and token-manipulation clusters, framed for authorized internal assessments (cluster descriptions carry that framing inline, e.g. the AD ACL-abuse cluster's "for authorized internal assessments … reversible proof, cleanup, evidence, and mitigations"). Transferable to LASR only as *knowledge documents* behind the existing scope/policy gates — the corpus proves the demand LASR's `knowledge.py` index would serve, but individual documents must be license-checked per `LICENSES.tsv` before any reuse. Verified 2026-12-18 against `library/LICENSES.tsv`: the `evasion/waf-bypass--waf-evasion` cluster (upstream `razor-ai/openhunt`) is **AGPL-3.0**, while `methodology/waf-profiling-bypass--agent-waf-profiler` (`H-mmer/pentest-agents`) and the methodology waf-bypass pack (`wgpsec/AboutSecurity`) are **`no-license-file`**. None of these WAF documents may be copied into LASR (Apache-2.0); only abstract schema ideas (e.g. profiling field names, the `BLOCKED ≠ SECURE` verdict rule) are safe to carry over.

### (c) OWASP Top 10 / CWE taxonomy mapping

No OWASP/CWE mapping layer found in the router/index machinery: classification is by **category → cluster → collection** with ATT&CK technique IDs in slugs (`t1136.002`, `t1550.002`…), tiers and counts. That is a *technique* taxonomy, orthogonal to LASR's new finding-level OWASP/CWE/WSTG mapping. The `INDEX.tsv` schema (router/category/cluster/tier/total/description/repo) is nevertheless a clean precedent for LASR knowledge-index metadata.

### (d) Skills / knowledge-base design

This is redcat's core contribution and the largest knowledge design in the set:

- **One router skill over a manifest-indexed corpus** (5,849 Markdown docs): the agent loads cluster-level guidance on demand instead of carrying the library in context — LASR's pinned-source BM25 chunks are a miniature of this, without clusters/tiers/gaps.
- **Tiering (`thin`→`elite`) + explicit `GAPS.tsv`**: coverage honesty is a first-class artifact — the corpus documents where it is thin instead of pretending completeness. LASR's frontier is runtime-level; redcat's gaps file is the knowledge-level equivalent.
- **Provenance discipline**: per-upstream license detection with status flags, link manifests, per-collection file counts — exactly the bookkeeping a multi-source knowledge index needs and LASR's single-manifest index does not yet have.

### (e) P5 TTDA / deception / trust

No deception/honeypot detection mechanism (corpus + router only). Trust machinery is at the packaging layer: license verification statuses, link checking, and the router's hypothesis gates (technique selection gated on signals — the "hypothesis-driven" posture). Nothing verifies target honesty; equally, nothing pretends to.

### (f) P6 code / context intelligence

The index *is* the context intelligence: ranked, clustered, tiered retrieval over a static corpus, with shell/Python router tooling. No code-graph or target-codebase intelligence; `methodology/` category holds tradecraft prose. For LASR P6 purposes the lesson is retrieval economics (cluster-first, document-on-demand), not code analysis.

### (g) P7 autonomous runtime / orchestration

Deliberately thin: `hooks/hooks.json` + router/gate scripts define *when* technique guidance is consulted; execution is delegated to whatever agent framework loads the skill. There is no planner/worker loop, blackboard or frontier in-repo — redcat assumes a host agent (in this environment it is consumed exactly that way).

### (h) Other high-value items

- `GAPS.tsv` as a maintained artifact: 137 rows of admitted gaps — a practice LASR's `docs/research/` notes could adopt per knowledge source.
- `INDEX.rank.json`: machine-ranked index alongside the human TSV — dual representation for humans and retrievers.
- `NOTICE.md` + per-source license files under `library/upstream-licenses/` make the aggregation legally auditable.

## What to borrow / what not to copy (license)

Mixed: **glue code MIT; library documents inherit heterogeneous upstream licenses** (Apache-2.0, no-license-file, etc. per `LICENSES.tsv`):

- **Borrow (patterns, license-safe):** manifest/index schema with tiers and gap tracking; per-source license-detection workflow (`LICENSES.tsv` columns); cluster-first retrieval economics for LASR's knowledge index; dual human/machine index formats.
- **Do not copy:** technique documents wholesale — each upstream repo's license governs its documents, and several sources have *no* license file (`no-license-file` status), meaning no rights to redistribute. Any LASR ingestion must filter by `found` + permissive license, per document.

## Scan limitations

Corpus-scale repo: structure, indexes, manifests and representative clusters were inspected; the 5,849 library documents were **not** individually read, and keyword totals for the full corpus were not produced. License conclusions sample `LICENSES.tsv` rows; a full redistribution audit would need row-by-row review.
