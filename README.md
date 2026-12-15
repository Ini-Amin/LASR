# LASR — Lean Autonomous Security Researcher

**Prototype v0.1.0 · Event-Sourced Graph Intelligence Runtime**

LASR is an experimental runtime foundation for evidence-first security research. This prototype validates the data and context architecture before any active testing capability is considered.

## Design principles

1. **Event store is canonical.** Events are append-only and hash-chained. Graphs are projections, not competing sources of truth.
2. **Evidence is immutable.** Evidence blobs are content-addressed by SHA-256. Context summaries never replace original evidence.
3. **Context is compiled per objective.** Mandatory constraints are retained; optional context is selected under a budget using deterministic relevance and diversity scoring.
4. **Stale evidence is not silently treated as current.** Source revision mismatches are surfaced and stale optional items are excluded from active context.
5. **Scheduling is bounded and deterministic.** The prototype ranks intents by expected utility per estimated cost and never executes them.
6. **No active target testing in this prototype.** There are no network, browser, shell, scanning, or exploitation tools.

## Current prototype scope

- SQLite WAL event store with a SHA-256 hash chain.
- Content-addressed evidence blob store.
- Typed SQLite graph projection with adjacency traversal.
- Source-revision staleness marker.
- Context compiler with mandatory retention, dependency closure, stale-item exclusion, MMR-style lexical diversity, and token-budget reporting.
- Deterministic budgeted intent scheduler.
- Offline demo and unit tests.

## Quick start

Python 3.11+ is required. The runtime prototype uses only the Python standard library.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
lasr demo --db ./lasr-demo.db --token-budget 120
```

On Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e .
lasr demo --db .\lasr-demo.db --token-budget 120
```

Run tests:

```bash
python -m pip install -e ".[dev]"
pytest
```

## Architecture

```text
Operator / future API
        |
        v
Control plane (future: authorization, capabilities, budgets)
        |
        v
Canonical event store + immutable evidence blobs
        |
        +------> Graph projections (surface / evidence / code / coverage)
        |
        v
Context compiler
  - mandatory context
  - dependency closure
  - stale invalidation
  - retrieval and diversity
  - token budget estimation
        |
        v
Deterministic scheduler (prototype only; no execution)
        |
        v
Future bounded workers behind external policy enforcement
```

See [architecture](docs/architecture.md), [roadmap](docs/roadmap.md), [threat model](docs/threat-model.md), and the [ADRs](docs/adr/).

## Important limitations

- Token estimates use a provider-independent `characters / 4` heuristic. They are not billing-grade tokenizer counts.
- Context diversity currently uses lexical Jaccard similarity, not embeddings.
- The graph is a lightweight SQLite projection, not a full Code Property Graph.
- Revision invalidation is explicit and local; no Git integration or incremental parser is included yet.
- The scheduler ranks and returns intents; it does not execute tools or contact targets.
- Hash chaining detects edits to the event sequence when checked against a trusted checkpoint. It is not a digital signature or tamper-proof audit service.
- Extractive digests are lossy navigation aids, not proof. Their source IDs must be retrieved when exact evidence is needed.

## Safety boundary

This repository is an offline architecture prototype. It intentionally contains no target interaction, reconnaissance, exploit, credential, persistence, evasion, or arbitrary command-execution capability. Any future security-testing adapter must be separately designed with authorization, scope enforcement, hard egress controls, rate limits, auditability, and human approval for consequential actions.

## License

Apache-2.0. See [LICENSE](LICENSE).
