# LASR — Lean Autonomous Security Researcher

**Prototype v0.2.0 · Event-Sourced Graph Intelligence Runtime**

LASR is an experimental runtime for evidence-first security research. Its central design goal is to compile small, relevant, provenance-preserving contexts from a durable event and graph state instead of replaying entire conversations into every model call.

## Project status

| Phase | Status | Delivered |
|---|---|---|
| P0 — Runtime foundation | **SHIPPED** | Append-only event log, content-addressed evidence, SQLite graph projection, context selection, extractive compaction, deterministic scheduler, offline demo |
| P1 — Context quality | **SHIPPED** | Tokenizer adapters, BM25, reciprocal-rank fusion, optional embeddings, graph-aware retrieval, context replay, retrieval benchmark |
| P2 — Graph intelligence | **PLANNED** | Deterministic reducers, typed graph projections, Git revision adapter, incremental CodeGraph |
| P3 — Runtime reliability | **PLANNED** | Snapshots, idempotency, concurrency recovery, usage ledger, observability and run manifests |
| P4 — Authorized capabilities | **PLANNED** | Explicit authorization context, policy-enforced read-only adapters, local-lab boundary, independent evidence verifier |

A phase is marked **SHIPPED** only when its acceptance tests pass and its Discriminator Review has no unresolved critical or high-severity blocker. See the roadmap and review records.

## Shipped capabilities

- SQLite WAL event store with append-only hash-chained events.
- SHA-256 content-addressed evidence blobs.
- Rebuildable SQLite graph projection and bounded neighborhood traversal.
- Mandatory context retention, dependency closure and stale-source warnings.
- Provider-aware tokenizer interface: approximate character heuristic, optional tiktoken and Hugging Face adapters.
- BM25 lexical retrieval, reciprocal-rank fusion, optional embedding backend and graph-neighborhood ranking.
- Budgeted context compilation with deterministic selection and lexical diversity control.
- Extractive digests with explicit provenance references.
- Context replay records for deterministic selection regression tests.
- Offline retrieval benchmark and deterministic budgeted intent scheduler.

## Quick start

Python 3.11+ is required. The core runtime uses only the Python standard library.

~~~bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
lasr demo --db ./lasr-demo.db --token-budget 450
lasr benchmark
~~~

On Windows PowerShell:

~~~powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev]"
pytest
lasr demo --db .\lasr-demo.db --token-budget 450
lasr benchmark
~~~

Optional tokenizer and embedding integrations:

~~~bash
python -m pip install -e ".[tokenizers,embeddings]"
~~~

Use TiktokenTokenizer for model/encoding-aware OpenAI token counts, HuggingFaceTokenizer for a locally cached Transformers tokenizer, or inject a provider SDK counter through CallableTokenizer. The default character heuristic is explicitly marked approximate.

## Architecture

~~~text
Canonical event store + immutable evidence
                 |
                 v
         Typed graph projections
                 |
                 v
            Context compiler
  mandatory constraints + dependency closure
  retrieval (BM25 / RRF / optional embeddings)
  graph relevance + diversity + token budget
                 |
                 v
       Deterministic task scheduler
                 |
                 v
   Future bounded capability adapters
~~~

## Development workflow

Each phase follows the same delivery cycle:

1. Implement the phase against explicit acceptance criteria.
2. Run unit, integration, replay and regression tests.
3. Run a Discriminator Review against correctness, security boundaries, evidence integrity, token economics and maintainability.
4. Fix all critical/high findings or document an explicit deferral.
5. Mark the phase SHIPPED and record the review in docs/reviews/.

## Documentation

- Architecture: docs/architecture.md
- Roadmap and acceptance gates: docs/roadmap.md
- Threat model: docs/threat-model.md
- Architecture decision records: docs/adr/
- Discriminator reviews: docs/reviews/

## License

Apache-2.0. See LICENSE.
