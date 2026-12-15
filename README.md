# LASR — Lean Autonomous Security Researcher

**Prototype v0.5.1 · Event-Sourced Graph Intelligence Runtime**

LASR is an experimental runtime for evidence-first security research. Its central design goal is to compile small, relevant, provenance-preserving contexts from durable event and graph state instead of replaying entire conversations into every model call.

## Project status

| Phase | Status | Focus |
|---|---|---|
| P0 — Runtime foundation | **SHIPPED** | Event store, immutable evidence, graph projection, context compiler and scheduler |
| P1 — Context quality | **SHIPPED** | Tokenizer adapters, BM25, RRF, optional embeddings, graph-aware retrieval, replay and benchmark |
| P2 — Graph intelligence | **SHIPPED** | Typed graph projections, replay checkpoints, Git revision adapter, incremental Tree-sitter Python CodeGraph |
| P3 — Runtime reliability | **SHIPPED** | Snapshots, idempotent ingestion, concurrent budget reservations, usage ledger, observability and manifests |
| P4 — Authorized capabilities | **SHIPPED** | Time-bounded authorization, read-only source capability, path-scoped loopback HTTP gateway, kill switch and evidence verifier |
| P5 — Target Trust & Deception Intelligence | **PLANNED** | Evidence-linked target trust, deception assessment and local synthetic benchmark |
| P6 — Advanced Code & Context Intelligence | **PLANNED** | Multi-language CodeGraph, deeper code analysis, incremental invalidation and adaptive context |
| P7 — Autonomous Research Runtime | **PLANNED** | Bounded agent orchestration, policy-enforced capabilities, evidence verification and finalization |
| P8 — Sec-ACE Integration & Evaluation | **PLANNED** | External benchmark adapters, controlled comparisons, ablations and final evaluation |

A phase is SHIPPED only after implementation, acceptance tests, documented limitations and a Discriminator Review. See docs/roadmap.md and docs/reviews/.

## Shipped capabilities

- Append-only hash-chained event store with idempotency-key conflict detection.
- Immutable SHA-256 content-addressed evidence and verified state snapshots.
- Rebuildable typed SurfaceGraph, EvidenceGraph, CoverageGraph and CodeGraph projections.
- Read-only Git snapshots and incremental Tree-sitter Python indexing.
- Provider-aware tokenizers, BM25, RRF, optional embeddings and bounded graph-aware retrieval.
- Mandatory-context retention, dependency-aware context cut, stale-source handling and extractive provenance digests.
- Objective/provider usage ledger with atomic reservations and budget limits.
- Structured JSONL telemetry and reproducibility manifests.
- Explicit authorization scope for local repositories, loopback origins and HTTP path prefixes.
- Local HTTP GET/HEAD gateway with rate limits, request budget, kill switch and audit trail.
- Independent evidence verifier requiring immutable SHA-256 evidence and verbatim proof quotes.
- Explicit finalization redaction for report drafts and completed task results; operational telemetry and original evidence remain unchanged.

## Redaction policy

Redaction is applied only at the finalization boundary through finalize_report_draft() or finalize_completed_task(). The final artifact retains hashes linking it to the original input and the output after redaction. Raw evidence, observations, event history and usage metadata are not silently rewritten.

Operational logs and evidence stores must be access-controlled. Do not place live credentials in free-text metadata or operational logs.

## Operator protection increment

Local inert evidence previews, private explicit JSON report export, and offline defensive-result accounting are documented in docs/reviews/operator-protection-increment.md. These are supporting controls, not completed P5–P8 phases.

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
.\\.venv\\Scripts\\Activate.ps1
py -m pip install -e ".[dev,codegraph]"
pytest
lasr demo --db .\\lasr-demo.db --token-budget 450
lasr benchmark
~~~

Optional tokenizer and embedding integrations:

~~~bash
python -m pip install -e ".[tokenizers,embeddings]"
~~~

Local-lab authorization example: examples/local-lab.scope.example.json. Edit the repository root and loopback origin, and explicitly set the allowed path prefixes before loading it.

## Development workflow

Each phase follows the same delivery cycle: define acceptance criteria, implement, run unit/integration/replay tests, perform an adversarial Discriminator Review, fix critical/high findings, and record the review before marking the phase SHIPPED. Each phase also has an internal benchmark suited to its capability; Sec-ACE is reserved for final external evaluation in P8.

## Documentation

- Architecture: docs/architecture.md
- Roadmap: docs/roadmap.md
- Threat model: docs/threat-model.md
- TTDA technical specification: docs/ttda/spec.md
- TTDA synthetic benchmark: docs/benchmarks/ttda-synthetic.md
- Sec-ACE evaluation plan: docs/benchmarks/sec-ace.md
- Architecture decisions: docs/adr/
- Discriminator reviews: docs/reviews/
- Release quality gate: docs/reviews/quality-gate.md

## License

Apache-2.0. See LICENSE.
