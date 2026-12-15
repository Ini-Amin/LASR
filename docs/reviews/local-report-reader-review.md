# Local report reader and defensive accounting — Discriminator Review

Status: implementation submitted; CI verification pending at this revision.
Review: in-session code and design review, not an independent security audit.

## Changes

- Strict local finalized-report envelope parsing: 4 MiB input limit, UTF-8, duplicate-key rejection, required fields, finite JSON values, bounded nesting, explicit timestamp timezone.
- Output-digest verification uses the existing Python finalization canonicalization. Source digest is declared only; no source or author verification is claimed.
- Standalone local HTML report reader using file selection, plain-text DOM rendering, no remote assets, network-blocking CSP and stale-read suppression. It displays declared digests and explicitly does not verify them.
- Defensive benchmark accounting preserves partial input and output token observations with independent reporting denominators. Only GHSA and Defense result summaries are supported; no task execution.
- CI uses read-only repository permissions and disables persisted checkout credentials.

## Review findings

| Concern | Resolution / regression evidence |
|---|---|
| Changed report content could appear intact | Recompute output digest in Python; modified-content regression test |
| Duplicate or malformed fields and non-finite numbers | Strict JSON parser, envelope validation and tests |
| Source digest mistaken for source authentication | Explicit limitation and source-digest fixture |
| Large input and nested JSON | Input byte ceiling and nesting validation; tests for oversized data |
| Report text interpreted as markup | Text-only DOM rendering; no HTML insertion, network connections or agent actions |
| Late file read replaces newer selection | Generation counter ignores superseded reads |
| Missing token measurements treated as zero or silently discarded | Separate counts for each measured field; regressions for partial and zero counts |
| CI checkout persists credentials | Disable persist-credentials; contents read-only |
| Phase completion overstated | README and roadmap continue to declare P5–P8 PLANNED |

## Limitations

The HTML reader is a static local utility. It does not run an agent, verify hashes, detect malware or certify reports. Browser-level interaction has not been automatically tested in this increment. Python digest verification is an integrity check, not a signature or redaction guarantee. A caller must authenticate and inspect the source before sharing. Imported benchmark records are caller-provided; no official Sec-ACE evaluation was executed. No new target-facing capability is introduced.

This increment is not a complete P5–P8 implementation. It creates no phase release records.
