# lasr-review

Review existing reports, evidence and externally graded defensive results on one machine. All eleven commands run from the same Rust binary. No Python environment, browser server, model credentials or database are required.

## Install

Build from this directory with a recent stable Rust toolchain.

```sh
cargo test --locked
cargo build --release --locked
bin=./target/release/lasr-review
```

For a Linux x86-64 artifact from GitHub Actions, unpack in a private directory, run `sha256sum -c SHA256SUMS`, then `chmod u+x lasr-review` and set `bin=./lasr-review`. The checksum detects transfer errors. Obtain the archive from a trusted CI run. The binary may need a compatible system libc.

## Open the interactive workspace

Open [ui/index.html](ui/index.html) from a local checkout or use the bundled `LASR.html` directly in a modern browser. The standalone file works without the Linux executable. To generate the same file from the installed Rust binary, run `"$bin" ui > LASR.html` in a new directory. Redirection may overwrite an existing file.

- Start with 24 synthetic cases. Click a failed case or a point to inspect measurements. On a narrow screen the detail view is a dialog. The map groups the first 32 planned cases by verdict. The spokes show membership only.
- Choose **Open JSON** or drop a graded [example](examples/graded.json). Filter, search and page through all cases. Switch to **Metrics** for denominators or **Usage** for measured token and cost coverage.
- **Export** produces an aggregate JSON summary of the entire dataset. No IDs, row data or report contents are included. This summary is for reading and cannot be imported as grades.
- **Reports** displays finalized artifacts as text with unverified metadata. Use `verify-report` in the CLI for digest checks. A report does not change the active evaluation.
- **History** keeps at most 25 session events with aggregate snapshots. Refreshing the page or resetting the demo clears them. This is volatile local history without persistent audit guarantees.

This interactive app contains browser JavaScript. It works offline, reads user-selected files and uses browser downloads. The Rust CLI embeds and emits the app. Calculation in the page uses browser numbers and accepts safe integer counts and totals. The CLI is authoritative for strict numeric validation. Local IDs and opened report contents are visible on screen. Only share the blank app or a reviewed summary. The existing `dashboard-defense` command still produces a script-free static summary.

## Check the release record

From this crate directory, run `"$bin" release-gate ../..`. This reads README and roadmap statuses P0–P8. P0–P4 have legacy status. For each later SHIPPED phase it checks order, acceptance boxes, review metadata, CI declaration, both document digests and finding resolutions. See [gate rules](../../docs/reviews/quality-gate.md).

JSON output includes `valid`, `issues`, `review_records` and `model_evaluation`. The last field is always false. Zero review records is possible even when status documents agree. The program does not invoke an AI model, contact GitHub, verify reviewer identity or judge document quality. Inspect only stable, trusted checkouts. The Rust checker rejects symlinked status documents and applies the 4 MiB limit per file.

## Create and verify a run manifest

```sh
work=$(mktemp -d)
"$bin" create-manifest examples/manifest-request.json "$work/run.json"
"$bin" verify-manifest "$work/run.json"
```

The request contains a nonblank `run_id`, a `safe_config` object and optional `repository_revision` and `tokenizer` strings. The manifest stores these fields unchanged. Use reviewed non-sensitive inputs only. A credential-like key anywhere inside the configuration causes rejection. This check cannot identify every private value.

Rust writes schema 2 with producer name, crate version, platform and UTC timestamp. It verifies both schema 2 and the existing Python RunManifest schema 1 within the supported integer JSON subset. Verification checks sorted compact UTF-8 JSON hashes of the configuration and of the envelope excluding `manifest_sha256`. A matching digest alone cannot establish origin. The CLI never prints configuration values.

Private creation uses the same Linux file publication rules as report finalization. Verification and release checks are read-only. The legacy Python code is only used for the optional cross-language tests, never at runtime.

## Inspect a local file

```sh
printf abc > sample.bin
hash=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
"$bin" verify-evidence sample.bin "$hash"
"$bin" preview-evidence sample.bin "$hash" 256
```

The preview checks the full SHA-256 first. The optional limit counts original bytes, defaults to 4096 and accepts 1–16384. Punctuation outside the literal allowlist, terminal controls and non-ASCII bytes are escaped. The JSON contains readable **private** data. Keep it out of logs. A digest mismatch returns status 1 with no preview.

## Finalize and read a private report

Linux with procfs and a filesystem supporting hard links is required for publication. Use a directory you own with no group or other access. Keep the directory and all ancestors under your control.

```sh
umask 077
work=$(mktemp -d)
printf '%s' '{"summary":"Reviewed","password":"example"}' > "$work/input.json"
"$bin" finalize report_draft "$work/input.json" "$work/report.json"
"$bin" verify-report "$work/report.json"
"$bin" render-report "$work/report.json" "$work/report.html"
printf 'Open %s/report.html locally\n' "$work"
```

- `finalize` accepts `report_draft` or `completed_task`. It hashes canonical contents, masks a copy, verifies its digest and publishes a new JSON file. It never edits the source.
- Masking replaces a whole sensitive field or suspect string. It can remove useful surrounding text and miss unrecognized secrets. Review both keys and values manually. A suspicious key containing an apparent assignment is rejected. The replacement count measures masked values, not substring matches.
- `render-report` checks the output digest, escapes markup and saves a script-free HTML copy with private permissions. This copy can still contain confidential data. The pretty-printed content limit before HTML escaping is 8 MiB.
- Both commands refuse existing destinations. New files have mode 0600. A late cleanup or directory sync error can occur after publication. Inspect the directory before retrying.
- A matching output hash authenticates neither author nor source. It does not protect the metadata or prove successful redaction. Keep both reports and originals private.

## Review graded results

Run from the crate directory. [Example data](examples/graded.json) is synthetic.

```sh
umask 077
"$bin" summarize-defense examples/graded.json
"$bin" dashboard-defense examples/graded.json > dashboard.html
```

The HTML dashboard is static and self-contained. Shell redirection can overwrite a file. JSON and HTML contain aggregates only. Neither command runs tasks or issues grades.

Use `family` equal to `Defense` or `GHSA`, a nonempty `planned_case_ids` array of unique nonblank strings and a `results` array. A row must have a unique planned `case_id` and an `outcome` of `passed`, `failed` or `error`. New optional fields keep old inputs valid. Consumers of the JSON output must allow the added `metrics` object.

| Input | Interpretation |
|---|---|
| `label.expected`, `label.predicted` | Two booleans per labeled row. TP, FP, FN and TN are independent of task outcome. |
| `context.relevant`, `context.selected`, `context.hits` | Nonnegative integer counts. Hits cannot exceed either count. Recall uses total hits / total relevant. Relevance uses total hits / total selected. |
| `cost_microusd` | Unsigned integer millionths of USD, including explicit zero. The mean divides by cost-reporting rows, including any recorded errors. |
| `input_tokens`, `output_tokens`, `cached_input_tokens` | Unsigned counts. Cache is included in input. The usage mean includes only rows with both input and output. It does not measure savings against a baseline. |

Completion counts pass and fail verdicts over all planned rows. Pass rate counts passes only. Precision is TP/(TP+FP), recall is TP/(TP+FN), F1 is 2TP/(2TP+FP+FN) and false positive rate is FP/(FP+TN). A zero denominator gives JSON null and an em dash in HTML. Partial totals have separate reporting counts. Rates and means use floating-point arithmetic. Use integer totals for reconciliation.

## Compatibility

- Reports, request documents and other review inputs retain the 4 MiB cap. The separate local evidence verifier, preview and telemetry statistics accept regular files up to 64 MiB. Final symlinks are refused. Use trusted paths; the file reader does not guarantee isolation from concurrent path changes.
- Duplicate JSON keys are refused. Report content supports null, booleans, strings, signed or unsigned 64-bit integers, arrays and objects to depth 64. Decimal numbers are rejected to avoid cross-encoder digest ambiguity. The serialized report must also fit 4 MiB.
- Timestamps require a real calendar date and time with a T separator, optional 1–9 fractional digits, and Z or a signed HH:MM offset. This covers normal Python finalizer output. The CLI is stricter than the initial Rust release.
- Exit codes are 0 for success, 1 for digest mismatch or rejected release claims and 2 for usage, validation or file errors.
- Direct dependencies remain serde, serde_json and sha2. Only Linux CI is verified. No verification of the minimum Rust version or byte-for-byte reproducible builds is claimed.

See the [migration and test handoff](../../docs/rust-handoff.md) for test IDs, limitations and phase status.

## Passive telemetry review

`verify-evidence` and `preview-evidence` authenticate local files up to 64 MiB in chunks without keeping the whole file. Preview remains capped at 16 KiB. A digest mismatch publishes no preview. The 4 MiB cap for report and request documents is unchanged.

`review-telemetry FILE SHA256 REQUEST.json` computes aggregates from authenticated network-flow CSV or mailbox JSONL, without exporting rows or following URLs. It verifies a bounded in-memory snapshot before computing results; it is not a streaming parser for unbounded log files. It does not contact services, execute commands or autonomously investigate targets.

Example request for an invented network log:

```json
{
  "format": "flow_csv",
  "filters": [{"field":"Protocol","op":"eq","value":6}],
  "group_by": ["Label"],
  "metrics": [{"name":"mean_packets","op":"mean","field":"Tot Fwd Pkts"}]
}
```

The result contains total and matched row counts, field count, group keys/counts, and named metrics with a valid-value count. With no group fields one aggregate group is returned. Supported metrics are distinct count, sum, mean, min, max, p95 (linear interpolation), and Pearson correlation (requires `other`). Nonfinite/missing numeric inputs are excluded with explicit denominators; undefined statistics are null.

Filters are AND-combined: eq, ne, in (array), gt, ge, lt, le, and restricted literal contains_ci/word_ci. Flow group fields are Label, Dst Port, Protocol; numeric fields are a fixed allowlist of standard flow counters. Mail group fields are from_domain, reply_domain, x_mailer, reply_domain_diff. Mail derived numeric fields are body_length (Unicode character count) and reply_domain_diff (0/1); reply_to is permitted for distinct counts only. Body supports literal count filters only and no raw address, subject or body is emitted by telemetry. Group labels are sanitized; treat categories and previews as untrusted data.

Resource bounds: 64 MiB evidence, 200,000 records, 512 groups, at most 8 filters, 2 group fields and 8 metrics per request. Invalid formats, unsupported fields and checksum mismatches fail closed. Run `lasr-review --help` for the CLI syntax.
