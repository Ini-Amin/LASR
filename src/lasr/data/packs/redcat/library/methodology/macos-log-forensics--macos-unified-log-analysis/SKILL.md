# macOS Unified Log Forensics

**Domain:** methodology - analyzing macOS unified logs and supporting artifacts.

## Purpose
Extract and interpret macOS unified log data for authentication, execution, persistence, and security control activity. Unified logs are rich but noisy, rotated, and partially privacy-redacted.

## When to use
- A macOS endpoint is part of an incident or security review.
- Persistence, TCC changes, Gatekeeper events, or suspicious logons need investigation.
- A live or archived macOS evidence set requires timeline reconstruction.

## Workflow
1. Preserve the evidence source and record macOS version, host time, and timezone.
2. Collect unified logs with archive format where possible to preserve private data behavior known at collection time.
3. Define predicates by subsystem, category, process, and time window before broad extraction.
4. Review launch agents and daemons, login items, and configuration profiles for persistence.
5. Check TCC permission changes, Gatekeeper and XProtect events, and quarantined downloads.
6. Review authentication, sudo, screen unlock, and remote access events.
7. Correlate log timestamps with file system artifacts, install history, and user activity.
8. Note private-redaction limits and log rotation gaps.

## Signals and validation
- Launch agent or daemon loading from a user-writable or temporary path.
- Permission grant to a process that does not normally request that capability.
- Quarantine or XProtect event preceding execution of a downloaded binary.
- Authentication or sudo activity that does not match user session and device unlock evidence.

## Pitfalls
- Treating redacted private fields as missing activity rather than privacy filtering.
- Losing evidence to log rotation before collection.
- Misreading subsystem and category names or confusing host and process fields.
- Ignoring APFS snapshots, configuration profiles, and non-standard launch paths.

## Output contract
- Filtered event timeline with subsystem, process, and raw message references.
- Persistence and configuration findings with file paths and metadata.
- Security control events and their supporting context.
- Collection limitations, redaction notes, and confidence-rated conclusions.
