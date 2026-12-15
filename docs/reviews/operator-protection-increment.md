# Operator protection and defensive evaluation increment

Status: implementation submitted; CI results must be checked before treating the increment as accepted.

This increment is intentionally narrower than P5–P8. It protects human operators and report artifacts rather than identifying or avoiding third-party deception systems. No target-facing capabilities, automatic execution, collection or agent integrations are added.

## Delivered code

- P5 supporting control: `lasr.artifact_safety.preview_evidence` verifies already-held evidence bytes against an expected SHA-256, then returns a bounded ASCII-escaped preview. It does not open, fetch, execute, or classify artifacts. Render as plain text only; previews may contain sensitive data and are for private local use.
- P6 supporting control: the same preview preserves the original bytes and verifies the entire evidence object before truncating the display. This is source integrity support, not an advanced CodeGraph or retrieval upgrade.
- P7 supporting control: `lasr.report_export.export_finalized_report` explicitly finalizes a copy, writes only a JSON report in an existing owner-only POSIX directory, and refuses overwrite. It does not execute tasks. Added finalization patterns for cookie headers, short authorization values and private-key blocks.
- P8 supporting control: `lasr.defensive_results.summarize_defensive_results` summarizes previously graded GHSA/Defense cases, including missing and failed cases in the total denominator. It does not run Sec-ACE, fetch datasets, or validate grading provenance.

Example report export (use a private local directory):

~~~python
from pathlib import Path
from lasr.report_export import export_finalized_report

directory = Path("private-reports")
directory.mkdir(mode=0o700, exist_ok=True)
export_finalized_report(directory / "review.json", {"summary": "Reviewed locally"})
~~~

## In-session discriminator review

| Concern | Control / test |
|---|---|
| Terminal escape sequences or markup in evidence | Escape nonliteral bytes; bounded output; plain-text display requirement |
| Truncated preview hides integrity mismatch | Hash full input before preview |
| Original evidence modified or redacted prematurely | Bytes are immutable; only explicit finalization redacts a separate report |
| Public or overwritten report | Owner-only directory, mode 0600, exclusive temporary file, no-overwrite publication |
| Existing destination symlink | Publication refuses any preexisting entry |
| Ambiguous/non-JSON values | Strict type and depth validation, finite numbers only |
| Cookie or private-key leakage in final text | Additional finalization patterns with synthetic regression fixtures |
| Benchmark success inflated by omitted cases | Fixed planned case IDs, duplicate rejection, missing/error counts, all-case denominator |
| Missing token counts disguised as measured zeros | Separate completeness counts; sums cover measured pairs only |

## Remaining limitations and acceptance

- This is an in-session code review, not an independent review or a security certification.
- A verified digest binds bytes to an expected hash, not to a trusted author. The preview is not a malware scanner or a secret-safe export.
- Redaction is heuristic. It cannot guarantee that a report contains no credentials, especially unknown or encoded secrets; review before sharing.
- POSIX report export requires a trusted directory and ancestors, and does not provide a sandbox, encryption, or crash-durability guarantee. It is intentionally unavailable on non-POSIX systems.
- Defensive results are supplied by the caller; no official Sec-ACE scoring or execution is claimed. Missing usage is not an estimate.
- P5–P8 remain PLANNED. Their full implementation and benchmark acceptance criteria are not satisfied by this increment. No release records are issued.
