# DFIR Evidence Triage

**Domain:** methodology - rapid evidence triage and indicator collection on compromised systems.

## Purpose
Collect volatile and high-value evidence quickly enough to support containment decisions while preserving integrity. Triage narrows scope; it does not replace full forensic acquisition.

## When to use
- A host is suspected compromised and a containment decision is pending.
- Multiple endpoints need quick assessment after a phishing or malware alert.
- A responder must decide which systems warrant deeper acquisition.

## Workflow
1. Confirm authority, scope, and whether the host can remain powered on safely.
2. Record system time, timezone, collector identity, and tool versions.
3. Collect volatile data first: processes, parent-child relationships, network connections, loaded modules.
4. Capture persistence locations: autoruns, scheduled tasks, services, startup folders, user profiles.
5. Collect recent authentication, execution, and security log excerpts with original event references.
6. Hash collected files and log packages, then copy them to read-only or remote storage.
7. Note indicators, suspicious artifacts, and confidence; recommend isolate, monitor, or deep-dive.
8. Hand off the bundle with a manifest and chain-of-custody record.

## Signals and validation
- Process parent-child chains that do not match installed software behavior.
- Network connections to unfamiliar destinations by processes that normally stay local.
- Persistence entries created near the suspected execution timestamp.
- Hash and manifest verification succeeds on a second system before analysis begins.

## Pitfalls
- Running collection tools that write files into the evidence path or alter timestamps.
- Capturing timestamps without timezone and clock offset information.
- Collecting everything and delaying the containment decision.
- Omitting tool versions and commands, making results hard to reproduce.

## Output contract
- Triage bundle manifest with file names, sizes, hashes, and collection timestamps.
- Indicator summary with source evidence and confidence.
- Host clock and timezone notes plus any collection limitations.
- Containment recommendation with rationale and follow-up collection requests.
