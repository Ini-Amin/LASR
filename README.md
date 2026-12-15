# LASR — Lean Autonomous Security Researcher

**Prototype v0.3.0 · Event-Sourced Graph Intelligence Runtime**

LASR is an experimental runtime for evidence-first security research. Its central design goal is to compile small, relevant, provenance-preserving contexts from durable event and graph state instead of replaying entire conversations into every model call.

## Project status

| Phase | Status | Delivered |
|---|---|---|
| P0 — Runtime foundation | **SHIPPED** | Event store, immutable evidence, graph projection, context compiler and scheduler |
| P1 — Context quality | **SHIPPED** | Tokenizer adapters, BM25, RRF, optional embeddings, graph-aware retrieval, replay and benchmark |
| P2 — Graph intelligence | **SHIPPED** | Typed graph projections, replay checkpoints, Git revision adapter, incremental Tree-sitter Python CodeGraph |
| P3 — Runtime reliability | **PLANNED** | Snapshots, idempotency, concurrency recovery, usage ledger and observability |
| P4 — Authorized capabilities | **PLANNED** | Explicit authorization context, policy-enforced read-only adapters, local-lab boundary and independent evidence verifier |

A phase is SHIPPED only after tests, acceptance criteria and a Discriminator Review. See docs/roadmap.md and docs/reviews/.

## Shipped capabilities

- Append-only SHA-256 hash-chained event store and immutable content-addressed evidence.
- Rebuildable, typed SurfaceGraph, EvidenceGraph, CoverageGraph and CodeGraph projections.
- Per-graph projection checkpoints and deterministic event replay.
- Read-only Git working-tree snapshots with content hashing and path/symlink checks.
- Incremental Tree-sitter Python indexing for files, declarations and conservative lexical call edges.
- Provider-aware tokenizers, BM25, RRF, optional embeddings and bounded graph-aware retrieval.
- Mandatory-context retention, dependency-aware context cut, stale-source handling and extractive provenance digests.
- Deterministic context replay, offline retrieval benchmark and budgeted intent scheduler.

## Quick start

Python 3.11+ is required. Core runtime uses the Python standard library.

~~~bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev,codegraph]"
pytest
lasr demo --db ./lasr-demo.db --token-budget 450
lasr benchmark
~~~

On Windows PowerShell:

~~~powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev,codegraph]"
pytest
lasr demo --db .\lasr-demo.db --token-budget 450
lasr benchmark
~~~

Optional tokenizer and embedding integrations:

~~~bash
python -m pip install -e ".[tokenizers,embeddings]"
~~~

Use TiktokenTokenizer for model/encoding-aware OpenAI token counts, HuggingFaceTokenizer for a locally cached Transformers tokenizer, or inject a provider SDK counter through CallableTokenizer. The default character heuristic is explicitly approximate.

## Development workflow

Each phase follows the same delivery cycle: implement acceptance criteria, run unit/integration/replay tests, perform an adversarial Discriminator Review, fix critical/high findings, and record the review before marking the phase SHIPPED.

## Documentation

- Architecture: docs/architecture.md
- Roadmap: docs/roadmap.md
- Threat model: docs/threat-model.md
- Architecture decisions: docs/adr/
- Discriminator reviews: docs/reviews/

## License

Apache-2.0. See LICENSE.
