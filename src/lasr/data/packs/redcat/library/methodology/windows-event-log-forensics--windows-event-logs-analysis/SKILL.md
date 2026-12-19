# Windows Event Log Forensics

**Domain:** methodology - analyzing Windows event logs for incident reconstruction.

## Purpose
Extract meaning from Windows security, system, application, and operational logs by correlating event identifiers, logon types, process lineage, and audit policy context. Event IDs alone are not findings.

## When to use
- A Windows host or domain investigation requires authentication and execution analysis.
- Suspicious process, service, scheduled task, or account activity is reported.
- Log gaps or audit policy issues must be assessed.

## Workflow
1. Collect EVTX files and related logs with hashes, noting collection time and timezone.
2. Confirm audit policy and log retention limits before interpreting gaps.
3. Parse and timeline security, system, application, PowerShell, and Sysmon logs where present.
4. Analyze authentication events with logon type, source address, and session context.
5. Trace process creation, parent-child relationships, and command-line evidence.
6. Review persistence-related events: services, scheduled tasks, account changes, startup changes.
7. Check for log clearing, audit policy changes, and time or clock modifications.
8. Correlate with endpoint file, network, and directory evidence.
9. Summarize findings with event references and collection limitations.

## Signals and validation
- A logon event paired with process creation and network activity from the same session.
- Service creation or scheduled task registration referencing an unusual binary path.
- Log clearing or audit policy change events near suspicious activity.
- Process lineage that contradicts expected application behavior or authenticated user context.

## Pitfalls
- Treating a logon event without checking logon type and session context.
- Ignoring log rotation, clearing, and forwarding delays that create apparent gaps.
- Relying on a single event identifier and missing adjacent corroborating events.
- Overlooking audit policy gaps that explain missing telemetry.

## Output contract
- Timeline with event IDs, timestamps, host, user, and key fields.
- Findings with evidence references and confidence.
- Persistence and indicator inventory where supported.
- Collection and audit-policy limitations plus follow-up evidence needs.
