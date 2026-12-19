# Memory Image Analysis

**Domain:** methodology - analyzing memory images for processes, code, and network state.

## Purpose
Recover runtime state from memory: processes, modules, network connections, injected code, credentials, and malware configuration. Memory findings should be validated against disk and log evidence.

## When to use
- A memory image is available from a suspect or compromised host.
- Malware may be fileless, injected, or runtime-only.
- Responders need volatile state to scope an incident.

## Workflow
1. Verify image hash and record acquisition method, tool, and host time.
2. Identify operating system and build, then select a matching profile or symbol set.
3. Enumerate processes, parent-child relationships, command lines, and session identifiers.
4. Compare loaded modules and memory mappings with expected images on disk.
5. Inspect network connections, sockets, and listening ports with owning process context.
6. Examine suspicious memory regions for permissions, private executable memory, and injected code.
7. Extract strings, configuration blocks, and credentials with context and redaction.
8. Correlate findings with disk artifacts, logs, and network telemetry.

## Signals and validation
- Process or module inconsistencies such as unlinked processes or mismatched path and memory image.
- Executable private memory regions not backed by a file and tied to a suspicious process.
- Network connections from processes that normally do not communicate externally.
- Extracted configuration or strings align with known malware behavior or network indicators.

## Pitfalls
- Using the wrong profile or symbol set and trusting malformed output.
- Assuming the process list is complete when rootkits or direct kernel manipulation are possible.
- Confusing acquisition-time artifacts with compromise artifacts.
- Leaving extracted secrets in shared reports or unprotected working directories.

## Output contract
- Process and module inventory with anomalies and evidence offsets or identifiers.
- Network connection summary with owning process and confidence.
- Extracted artifacts: configuration, strings, code regions, and credential notes with redaction.
- Findings linked to corroborating evidence and remaining uncertainties.
