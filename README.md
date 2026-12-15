# LASR — Lean Autonomous Security Researcher

**Prototype v0.5.0 · Event-Sourced Graph Intelligence Runtime**

LASR is an experimental runtime for evidence-first security research. Its central design goal is to compile small, relevant, provenance-preserving contexts from durable event and graph state instead of replaying entire conversations into every model call.

## Project status

| Phase | Status | Delivered |
|---|---|---|
| P0 — Runtime foundation | **SHIPPED** | Event store, immutable evidence, graph projection, context compiler and scheduler |
| P1 — Context quality | **SHIPPED** | Tokenizer adapters, BM25, RRF, optional embeddings, graph-aware retrieval, replay and benchmark |
| P2 — Graph intelligence | **SHIPPED** | Typed graph projections, replay checkpoints, Git revision adapter, incremental Tree-sitter Python CodeGraph |
| P3 — Runtime reliability | **SHIPPED** | Snapshots, idempotent ingestion, concurrent budget reservations, usage ledger, observability and manifests |
| P4 — Authorized capabilities | **SHIPPED** | Time-bounded authorization, read-only source capability, loopback-only HTTP gateway, kill switch and independent evidence verifier |

All phases have acceptance tests and a recorded Discriminator Review. See docs/roadmap.md and docs/reviews/.

## Shipped capabilities

- Append-only hash-chained event store with idempotency-key conflict detection.
- Immutable SHA-256 content-addressed evidence and verified state snapshots.
- Rebuildable typed SurfaceGraph, EvidenceGraph, CoverageGraph and CodeGraph projections.
- Read-only Git snapshots and incremental Tree-sitter Python indexing.
- Provider-aware tokenizers, BM25, RRF, optional embeddings and bounded graph-aware retrieval.
- Mandatory-context retention, dependency-aware context cut, stale-source handling and extractive provenance digests.
- Objective/provider usage ledger with atomic reservations and budget limits.
- Structured JSONL telemetry with sensitive-key redaction and reproducibility manifests.
- Explicit authorization scope for local repositories and loopback lab origins.
- Local HTTP GET/HEAD gateway with rate limits, request budget, kill switch and audit trail.
- Independent evidence verifier requiring immutable SHA-256 evidence and verbatim proof quotes.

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

Local-lab authorization example: examples/local-lab.scope.example.json. The example must be edited with a real local repository path and a specific loopback lab origin before it can be loaded.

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
