# LASR — Release inventory

> **Historical record.** The [current Rust handoff](rust-handoff.md) documents the seven-command CLI and the migration tests. The inventory below refers to an earlier revision.

Snapshot: 4558be820107a86e59d4580b7a805a097f64824c

This is a factual record of what is and is not available in the prototype at the above revision. It is not a development specification or a set of instructions for reproducing omitted capabilities.

## Current runtime

- Python 3.11+, SQLite; optional Tree-sitter, tokenizer and embedding integrations.
- CLI and standalone offline HTML report reader.
- No Rust source, Cargo manifest, or verified Rust build at this revision.
- A Rust-first runtime was discussed but has not been implemented.

## Availability and reason for non-delivery

| Area | Status | Reason / qualification |
|---|---|---|
| P0–P4 foundation | Shipped prototype | Legacy phase status; not an independently certified production system |
| P5 TTDA engine | Not implemented | Target-trust design documents exist. Anti-honeypot/evasion functionality was not implemented due to safety constraints. |
| P5 operator protection | Partial | Local evidence preview, report privacy controls and synthetic regression evaluation; not OS-level isolation |
| P6 multi-language CodeGraph | Not implemented | Python indexing only |
| P6 context intelligence | Partial | Existing lexical/hybrid retrieval and context compiler; advanced implementation and validation incomplete |
| P6 auto-compaction | Partial | Basic provenance-preserving extractive compaction; advanced capability unverified |
| P7 autonomous research runtime | Not implemented | Autonomous offensive execution was not implemented due to safety constraints |
| P7 reporting | Partial | Explicit local finalization, private POSIX export, and output-digest inspection |
| P8 Sec-ACE integration | Not implemented | Offline result accounting exists but is not an official harness integration |
| P8 Sec-ACE evaluation | Not run | Official dataset, container execution and model-provider access were not available in the previous execution environment |
| Full web UI | Not implemented | Standalone report reader only |
| Rust rewrite | Not started | No Cargo workspace or Rust implementation; no language-migration performance measurements |

Not all missing features were withheld for safety reasons. Some are simply incomplete engineering work, and official benchmark results are absent because evaluation has not been executed. The project has not reached P8.

## Measurement inventory

| Metric | Verified status |
|---|---|
| Unit/regression tests | 135 passed |
| Release metadata gate | PASS |
| Synthetic report privacy | 32/48 baseline; 48/48 revised |
| Retrieval recall | Existing synthetic benchmark only; no official Sec-ACE result |
| Context relevance | No validated end-to-end result |
| Token efficiency | Token counting/budget support exists; comparative end-to-end measurement absent |
| Precision / recall / false positives | No validated system-level results |
| Task completion | No official benchmark result |
| Cost per task | Accounting foundation only; no comparable measured Sec-ACE result |
| P95 latency / memory / binary size | No Python-versus-Rust benchmark |

The 48 observations in the report-privacy evaluation were targeted synthetic regression fixtures, not an independent held-out benchmark. No claim of general security effectiveness follows from these counts.

## Verification references

- [Last verified implementation commit](https://github.com/Ini-Amin/LASR/commit/4558be820107a86e59d4580b7a805a097f64824c)
- [CI run and synthetic privacy evaluation](https://github.com/Ini-Amin/LASR/actions/runs/49593537908)
- [Report privacy benchmark scope](benchmarks/report-privacy.md)
- [Phase release criteria](reviews/quality-gate.md)
- [Roadmap](roadmap.md)

P5–P8 remain PLANNED. No new phase release record, Rust port, or independent audit is claimed.

## Subsequent Rust review increment

A separate Rust review utility was added at implementation commit [25f79b5](https://github.com/Ini-Amin/LASR/commit/25f79b55a1895ecc82db720e3269537c9ecd00a1). It is not a rewrite of the LASR engine. The initial [CI run](https://github.com/Ini-Amin/LASR/actions/runs/49601545532) passed 13 Rust unit tests, release compilation, and a local CLI smoke test. The Python core and historical phase statuses remain unchanged. See [scope and compatibility limits](../tools/lasr-review/README.md).
