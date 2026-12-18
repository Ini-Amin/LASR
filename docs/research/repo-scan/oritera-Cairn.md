# Repo scan — oritera/Cairn

| Field | Value |
|---|---|
| Repo URL | https://github.com/oritera/Cairn |
| Commit SHA | `8e7e0ea67552383851dfcabfba0c4e9c8d007878` |
| Commit date | 2026-09-07T23:22:56+08:00 |
| License | AGPL-3.0 (`LICENSE`) |
| scanned_at | 2026-12-18 |
| Language / size | Python; 101 files, ~9.3 MB working tree. Python 56, Markdown 16, JS 11, YAML 5. |
| Tests | Minimal in-tree test presence observed (dispatcher contracts/models; counted by filename; not run) |
| Scan checkout | `/home/amen/Downloads/opencodejb/repo-scan-clones/Cairn` (shallow clone, read-only scan, no repo code executed) |

Scope of scan: static structural and keyword review of `cairn/src/cairn/` (dispatcher, protocol, runtime, scheduler, tasks, workers), `docs/`, README and dispatch example configs. Search terms included `waf, canary, owasp, cwe, taxonomy, frontier, skill, knowledge, blackboard, graph, state, search`.

## Architecture summary

- **General-purpose state-space search engine, pentest is one instantiation.** README thesis: "It defines no roles, no workflows. Given an origin and a goal, it searches for a path through an unknown state space." Domain content (hosts, facts) enters as graph state, not as built-in pentest phases.
- **Dispatcher core** (`cairn/src/cairn/dispatcher/`): `contracts.py`/`models.py` typed task contracts, `scheduler/loop.py` + `scheduler/worker_select.py` (which worker takes which task), `tasks/{bootstrap,explore,reason,common}.py` (task-type decomposition), `output_parser.py`, `prompting.py`.
- **Worker adapters** (`dispatcher/workers/adapters/{claudecode,codex,pi,mock}.py` over `workers/base.py`): external agent CLIs are interchangeable backends behind one interface; mock adapter enables contract testing without any model.
- **Runtime plumbing** (`dispatcher/runtime/`): local process and container backends, heartbeat, cancellation, startup healthcheck; `protocol/client.py` talks to a Cairn server; `container/` + `Dockerfile`/`docker-compose.yaml` package the server. Dispatch behavior is config-driven (`dispatch.example.yaml`, `dispatch_mock.yaml`).

## LASR-relevant findings

### (a) Canary / WAF vendor fingerprinting and blocking-vs-passive detection

Nothing found: zero files mention `waf` or `canary`. Cairn is deliberately domain-free — response classification is a *task prompt* concern, not engine code. There is no signal layer analogous to LASR's canary, pacing or frontier verdicts in the engine.

### (b) WAF bypass / evasion strategy (authorized testing)

Nothing found (zero hits). By design: the engine searches a state space; *how* a probe is transported is the worker backend's problem. No authorized-testing adaptation strategy exists in-repo to borrow or contrast.

### (c) OWASP Top 10 / CWE taxonomy mapping

Nothing found (`owasp`/`taxonomy`/`frontier`: 0; `cwe`: 1 incidental file). Cairn's graph nodes are generic state/fact entities; any vulnerability vocabulary would come from task prompts authored by the deploying team. LASR's deterministic taxonomy has no counterpart here.

### (d) Skills / knowledge-base design

Essentially none (`skill`: 1 file; `knowledge`: 0). What exists in place of skills: `prompting.py` prompt construction per task type, and worker adapters that inherit the *external* agent's own skill ecosystem (Claude Code/Codex skills). The knowledge surface is the growing state graph itself (`graph`: 29 files — the core abstraction).

### (e) P5 TTDA / deception / trust

No deception/honeypot handling. Trust-relevant design is at the contract boundary: typed `contracts.py`, output parsing/validation (`output_parser.py`), healthchecks before task dispatch, heartbeat + cancellation for runaway workers. Verification of *graph writes* is structural (schema) rather than evidentiary — LASR's hash-bound evidence discipline is strictly stronger.

### (f) P6 code / context intelligence

No code-indexing. Context intelligence = graph state selection: the scheduler/reason task decides which subgraph a worker sees. This is the same bet LASR's intent-scoped worker snapshots make, but Cairn keeps the selection logic domain-free and prompt-driven rather than (endpoint × identity × class) frontier cells.

### (g) P7 autonomous runtime / orchestration

The cleanest small dispatcher in the scanned set: bootstrap → explore/reason task loop, worker selection as a separate policy function, container/local backend symmetry, mock-driven contract tests via `dispatch_mock.yaml`. Coordination is graph-mediated (workers read/write state; scheduler picks next task) rather than LASR's planner-intent/claim model — fewer moving parts, also fewer guarantees (no finish-gate, no frontier obligation).

### (h) Other high-value items

- **Worker-adapter pattern**: one `base.py` interface, four backends incl. a mock — a template for testing LASR team-loop behavior against scripted workers without provider spend (LASR's `ScriptedProvider` plays this role at the LLM layer instead).
- **Task-type split** (bootstrap/explore/reason) as an alternative to LASR's planner/worker split: "reason" as a first-class state-space operation, not just planning.
- Config-as-behavior (`dispatch*.yaml`): scheduler/worker policy in reviewed config files rather than code.

## What to borrow / what not to copy (license)

AGPL-3.0 — **patterns only, no code/text copying**:

- **Borrow (design):** adapter interface discipline for worker backends; mock-backend contract configs for hermetic orchestration tests; explicit task-type taxonomy (bootstrap/explore/reason) as vocabulary for LASR intent kinds.
- **Do not copy:** engine code or prompts. Cairn intentionally omits everything LASR treats as core (evidence binding, frontier obligations, taxonomy, canary) — it is a substrate, not a security methodology.

## Scan limitations

Small repo (101 files) but shallow-clone keyword sweeps only; `docs/` prose and the JS frontend were skimmed, not exhaustively read. Server-side graph store internals (if any beyond the dispatcher) were not deeply audited.
