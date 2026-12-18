# Repo scan — vxcontrol/pentagi

| Field | Value |
|---|---|
| Repo URL | https://github.com/vxcontrol/pentagi |
| Commit SHA | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` |
| Commit date | 2026-12-05T18:16:54+03:00 |
| License | MIT for source (`LICENSE`, Copyright (c) 2025 PentAGI Development Team); `EULA.md` governs distributed images/web UI and states MIT prevails for source code; also `NOTICE`, `licenses/` |
| scanned_at | 2026-12-18 |
| Language / size | Go + TypeScript; 1,785 files, ~155 MB working tree. Go 788, TS 279, TSX 276, Markdown 101, SQL 62. |
| Tests | Go `*_test.go` alongside packages (e.g. `backend/pkg/controller/flow_test.go`), frontend tests; not run |
| Scan checkout | `/home/amen/Downloads/opencodejb/repo-scan-clones/pentagi` (shallow clone, read-only scan, no repo code executed) |

Scope of scan: static structural and keyword review of README, `backend/` (Go API, controllers, docker sandbox, providers, templates), `frontend/`, `examples/` prompts/guides and compose files. Search terms included `waf, cloudflare, canary, owasp, cwe, taxonomy, frontier, honeypot, deception, knowledge, graphiti, supervision`.

## Architecture summary

- **Self-hosted multi-agent platform.** Go backend (`backend/cmd/pentagi`, `backend/pkg/{controller,server,docker,providers,tools,database,graph,graphiti,schema}`), React/TypeScript frontend, PostgreSQL (+pgvector), optional Neo4j via Graphiti, Langfuse observability (`docker-compose*.yml`, `README.md:60-80`).
- **Agents run tools in an isolated Docker sandbox** — 20+ professional tools (nmap, Metasploit, sqlmap…) executed container-side, with an "agent supervision" layer (execution monitoring, task planning) aimed at helping smaller open models stay on track (`README.md:63`, "Agent Supervision" section). Recent versions add giving agents Docker access without giving away the host, and multi-tenancy via `tenant_id`.
- **Prompt templates as files.** Role prompts are Go templates under `backend/pkg/templates/prompts/` (`pentester.tmpl`, `memorist.tmpl`, `adviser.tmpl`, `enricher.tmpl`, `coder.tmpl`, `primary_agent.tmpl`, `installer.tmpl`, plus `question_*` variants) — the prompt surface is data, not code.
- **Memory stack.** Results/approaches persist in PostgreSQL with pgvector for later flows; optional Graphiti knowledge graph over Neo4j tracks hosts/services/findings semantically (`backend/pkg/tools/graphiti_search.go`, `backend/pkg/graphiti/`). Tools include web searchers (DuckDuckGo, Sploitus CVE search) under `backend/pkg/tools/searchers/`.
- **Provider breadth.** 10+ LLM providers (OpenAI, Anthropic, Google, Bedrock, DeepSeek, GLM, Kimi, Qwen, MiniMax, Mistral, xAI, Ollama/vLLM, Azure) behind one config; REST + GraphQL APIs. PentAGI Enterprise adds agent profiles, plugins/MCP and an attack-chain view (not in this OSS tree).

## LASR-relevant findings

### (a) Canary / WAF vendor fingerprinting and blocking-vs-passive detection

No canary layer exists (`canary`: 0 files). `waf` appears in 11 files but almost entirely incidental: one mention in `examples/prompts/base_web_pentest.md`, a `wafer`-substring class of hits in Go code, and search-result testdata HTML/JSON fixtures. There is no vendor fingerprint table, no blocking-vs-passive split, and response classification is left to the pentester agent reading raw tool output.

### (b) WAF bypass / evasion strategy (authorized testing)

No dedicated mechanism. Evasion-relevant surface is environmental rather than technical: agents execute from Docker containers (fresh network identities per task are possible operationally), which changes source-IP reputation incidentally — but the repo does not present this as a WAF strategy, and there is no challenge/rate-limit handling logic to reuse.

### (c) OWASP Top 10 / CWE taxonomy mapping

Present only as *content*, not machinery: `owasp` (5 files) and `cwe` (4 files) hits are the example web-pentest prompt, DuckDuckGo/Sploitus search fixtures (`ddg_result_owasp_vulnerabilities.html`, `sploitus_result_cve_2026.json`) and template wording. `taxonomy` (8 files) is likewise prompt/doc vocabulary. No structured CWE/OWASP identifiers are attached to findings, validated, or aggregated — LASR's new deterministic `taxonomy.py` is strictly more systematic than anything here.

### (d) Skills / knowledge-base design

- **Knowledge = retrieval infrastructure**, not playbooks: pgvector embeddings over past flows plus Graphiti temporal knowledge graph (hosts/services/findings as nodes, semantic search tool for agents). The "memorist" prompt template (`memorist.tmpl`) is a dedicated role that curates what gets remembered — a clean separation LASR does not have (planner/worker only).
- **No SKILL.md-style skill packs** in the OSS tree; behavior lives in the `.tmpl` prompt templates and tool definitions. `examples/guides/` holds operator guides (vLLM sizing, OpenVAS image, worker nodes), not agent technique knowledge.
- `examples/prompts/base_web_pentest.md` + `scope_of_work_pentest.md` are user-facing starter prompts — effectively scope templates, a small UX idea.

### (e) P5 TTDA / deception / trust

No honeypot/deception handling (0 hits for both). Trust posture is infrastructural: Docker isolation of tool execution, supervision/monitoring of agent steps, audit via Langfuse traces, and tenant separation. Nothing verifies that *target content* is honest — the mirror image of LASR's counterdeception stance.

### (f) P6 code / context intelligence

Retrieval over past-run memory (pgvector) and the knowledge graph is the context intelligence; there is no target-codebase indexing. `backend/pkg/flowfiles` manages flow-attached files. Langfuse integration provides execution observability rather than code understanding.

### (g) P7 autonomous runtime / orchestration

The most productionized runtime of the scanned set: flow lifecycle in `backend/pkg/controller` (flows/flows tests), containerized worker execution with supervision, heartbeat/cancellation patterns, multi-provider failover configs, REST/GraphQL automation. Coordination model is flow-scoped agent teams (primary agent + specialists) rather than a shared blackboard/frontier; `frontier` hits (4 files) are incidental wording, not a blind-spot frontier mechanism.

### (h) Other high-value items

- Prompt-as-template discipline (`templates/prompts/*.tmpl`) keeps role text reviewable and diffable — LASR's prompts are inline Python strings.
- Search-as-tool (DuckDuckGo + Sploitus CVE lookup) with fixture-backed tests is a pragmatic knowledge-acquisition pattern, though it makes runs non-hermetic by design.

## What to borrow / what not to copy (license)

MIT for source code; `EULA.md` adds terms for pre-built Docker images and web UI, with the MIT license prevailing for source-code conflicts. Legally permissive for pattern borrowing with attribution, but the codebase is a full platform (Go API + React UI + compose stack), far outside LASR's stdlib-first scope:

- **Borrow (patterns):** dedicated "memorist" curation role between workers and long-term memory; embedding/KG retrieval as a *separate* layer from the event ledger; prompt templates as files.
- **Do not copy:** the platform itself (auth, tenancy, GraphQL schema, frontend) and its incidental WAF/OWASP content. Nothing here implements canary, taxonomy or frontier semantics LASR needs.

## Scan limitations

Shallow single-commit clone (~155 MB); sweeps covered `backend/`, `frontend/src`, `examples/` by keyword presence (the `waf` count is inflated by substring matches). Enterprise features referenced in README are not in this tree and were not assessed.
