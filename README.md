# LASR

**Lean Autonomous Security Researcher**

*Event-sourced evidence. Graph-based context. Reproducible review.*

[Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md) · [Discriminator](docs/reviews/quality-gate.md) · [Threat model](docs/threat-model.md) · [Tests](https://github.com/Ini-Amin/LASR/actions)

---

LASR is a Python research-runtime prototype centered on immutable evidence, rebuildable graph projections, bounded context, and auditable results. Its current capabilities are local and read-only except for explicit report finalization.

## 01 / Current release

| Version | Runtime | Delivery |
|---|---|---|
| 0.5.1 prototype | Python 3.11+ · SQLite | P0–P4 shipped; P5–P8 incomplete |

| Phase | Status | Focus |
|---|---|---|
| P0 — Runtime foundation | **SHIPPED** | Event history, evidence, graph projection |
| P1 — Context quality | **SHIPPED** | Tokenizers, lexical/hybrid retrieval, context compiler |
| P2 — Graph intelligence | **SHIPPED** | Typed projections, Git revision adapter, Python CodeGraph |
| P3 — Runtime reliability | **SHIPPED** | Snapshots, usage accounting, manifests |
| P4 — Authorized capabilities | **SHIPPED** | Read-only local capabilities, scope checks, audit |
| P5 — Target Trust & Deception Intelligence | **PLANNED** | Operator protection controls available; phase incomplete |
| P6 — Advanced Code & Context Intelligence | **PLANNED** | Existing Python graph and context foundation; phase incomplete |
| P7 — Autonomous Research Runtime | **PLANNED** | Local reporting utilities available; phase incomplete |
| P8 — Sec-ACE Integration & Evaluation | **PLANNED** | Defensive-result accounting available; phase incomplete |

PLANNED includes partial implementation. A green CI run is not a phase release.

## 02 / Available now

| Layer | What exists |
|---|---|
| Evidence | Append-only event history, SHA-256 blobs, snapshots, inert previews |
| Graph | Rebuildable typed projections, read-only Git snapshots, Python syntax indexing |
| Context | BM25, RRF, optional embeddings, dependency-aware context selection and provenance |
| Controls | Explicit scope, loopback-only GET/HEAD, request limits, kill switch |
| Reporting | Explicit finalization redaction, private POSIX JSON export, output-digest inspection |
| Evaluation | Synthetic tests, offline GHSA/Defense result summaries, release-evidence validation |
| Interface | CLI and standalone offline finalized-report reader |

## 03 / Not shipped

- P5–P8 as complete, acceptance-tested releases.
- Full target-trust/deception assessment. Honeypot evasion and autonomous attack execution are not available capabilities.
- Advanced multi-language graph analysis beyond the current Python implementation.
- A full integrated web dashboard or general-purpose autonomous runtime. The standalone viewers and the Rust dashboard work on local files.
- Official Sec-ACE integration, official benchmark scores, or an independently audited security certification.

[Historical release inventory](docs/release-inventory.md) records the earlier Python snapshot. See the [Rust handoff](docs/rust-handoff.md) for the current migration.

These are statements of current availability, not implementation instructions. See the [roadmap](docs/roadmap.md) for existing delivery status and the [operator-protection review](docs/reviews/operator-protection-increment.md) for limitations.

## 04 / Run locally

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,codegraph]"
pytest
python -m lasr.release_gate
lasr demo --db ./lasr-demo.db --token-budget 450
lasr benchmark
```

Windows PowerShell: activate with `.\.venv\Scripts\Activate.ps1` after creating the virtual environment. Private JSON export requires POSIX permissions.

Optional tokenizer and embedding dependencies:

```bash
python -m pip install -e ".[tokenizers,embeddings]"
```

## 05 / Inspect a report

Open [ui/report-reader.html](ui/report-reader.html) from a local checkout in your browser, then select a finalized JSON report. The reader uses no remote assets or network requests. It is read-only and does not verify report digests.

For an offline output-digest check, use the Python inspector:

```python
from pathlib import Path
from lasr.report_inspection import inspect_finalized_report

result = inspect_finalized_report(Path("report.json").read_bytes())
print(result.output_digest_matches)
```

A matching digest is not authentication or proof that redaction is complete. Original evidence is preserved; redaction is applied only at explicit finalization. Keep evidence and reports private and review them before sharing.

## Rust review utility

[lasr-review](tools/lasr-review/README.md) is a standalone Rust utility. The [interactive review app](tools/lasr-review/ui/index.html) can be opened directly from a local checkout. Select **Open JSON** to load graded records or a finalized report. The app opens with synthetic data and runs offline. See [workspace behavior and references](docs/review-workspace.md) and the [implementation review](docs/reviews/review-workspace.md).

The CLI has eleven commands, including release checks and run manifests. Verify evidence, preview escaped bytes, finalize private reports, verify their contents, render reports as HTML, or review existing grades in JSON and an offline dashboard. The binary uses three direct dependencies and runs without Python. Private file publication currently requires Linux with procfs.

```sh
cd tools/lasr-review
cargo test --locked
cargo build --release --locked
umask 077
./target/release/lasr-review release-gate ../..
./target/release/lasr-review ui > LASR.html
./target/release/lasr-review summarize-defense examples/graded.json
./target/release/lasr-review dashboard-defense examples/graded.json > dashboard.html
```

[Handoff Rust dan TDD](docs/rust-handoff.md) maps Python modules, tested Rust behavior, pending work and exclusions. The Python runtime remains in place. Dashboard figures from the example describe synthetic records only.

## 06 / Quality gate

**Discriminator Review** is a documented review process. No discriminator model is configured or invoked. The Rust and Python gates check declarations and file digests. A green gate does not establish that an independent reviewer examined the work.

[Offline report privacy evaluation](docs/benchmarks/report-privacy.md) compares the explicit finalization code with a pinned prior revision using synthetic report fixtures. It is not an official Sec-ACE score.

Every phase requires implementation, acceptance tests, actual benchmark evidence, and an implementation-level Discriminator Review with no unresolved Critical/High findings. CI verifies declared release records, not their independent truth. P0–P4 are legacy release records.

[Release-gate specification](docs/reviews/quality-gate.md) · [Review records](docs/reviews/) · [Defensive evaluation plan](docs/benchmarks/sec-ace.md)

---

Apache-2.0 · [LICENSE](LICENSE)
