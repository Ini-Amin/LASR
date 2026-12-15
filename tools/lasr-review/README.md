# lasr-review

A standalone Rust CLI for local, human-operated review of already-held evidence, finalized reports, and already-graded defensive evaluation results. It has no network interface, model calls, process spawning, or integration with the LASR execution runtime.

Three direct dependencies: serde, serde_json and sha2. Python is not needed to run the resulting binary.

```bash
cargo build --release
cargo test
./target/release/lasr-review verify-report report.json
./target/release/lasr-review verify-evidence local-file.bin EXPECTED_SHA256
./target/release/lasr-review summarize-defense graded-results.json
```

Summary input is a JSON object with a family (GHSA or Defense), planned_case_ids (a nonempty array of unique strings) and results (already-graded case records: case_id, outcome passed/failed/error and optional nonnegative input_tokens, output_tokens, cached_input_tokens).

## Compatibility and limitations

- All commands accept only explicit local regular files, up to 4 MiB. Use operator-controlled directories. This is not a filesystem sandbox, and ancestor paths and concurrent path replacement are not hardened.
- Output digest verification is limited to existing Python finalizer artifacts whose content is JSON strings, exact 64-bit integers, booleans, null, arrays and objects. Float formatting and larger integers are rejected rather than guessed. Timestamp is checked for nonempty text only, not fully parsed.
- Digests do not prove author identity, verify the declared source hash, or certify redaction. No raw report or evidence contents are printed.
- Defensive summary counts missing cases, failed cases, errors and measured token denominators; it does not grade or run Sec-ACE.
- The crate is independent of the Python runtime; it does not replace P1–P8 or claim a complete language migration. Initial CI generates the dependency lock, which must be retained before reproducible locked builds can be claimed.

## Discriminator review

In-session review: no unsafe Rust, bounded input, strict duplicate-key parsing, deterministic JSON key order, rejected incompatible numeric representations, checked integer accumulation, explicit missing case counts, and error messages without raw input. Regression tests cover these cases. CI compilation and execution are the implementation gate. This is not an independent security audit.
