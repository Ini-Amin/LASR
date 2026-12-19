# Linux System Artifact Forensics

**Domain:** methodology - analyzing Linux system artifacts for compromise and persistence.

## Purpose
Examine Linux authentication, persistence, execution, and account artifacts to reconstruct activity and identify tampering. Preserve the distinction between host-level evidence and container-level artifacts.

## When to use
- A Linux server or workstation is involved in an incident.
- Persistence, unauthorized accounts, or suspicious execution must be assessed.
- A collected image, triage bundle, or live system needs artifact review.

## Workflow
1. Verify evidence hashes and record host timezone, clock, distribution, and kernel where available.
2. Review authentication and authorization logs, including journal continuity and rotation gaps.
3. Inspect systemd units, timers, sockets, and drop-ins for unexpected services or execution.
4. Check cron, at, and anacron jobs across system and user spool directories.
5. Review account databases, sudoers, SSH keys, and authorization settings for changes.
6. Examine shell history, editor artifacts, package manager logs, and recently modified binaries.
7. Review running processes, open files, network state, and kernel modules for live triage.
8. Correlate timestamps, log gaps, and deleted files with file system evidence.
9. Summarize findings, persistence inventory, and confidence.

## Signals and validation
- Systemd unit or cron entry referencing paths outside normal package ownership.
- New account or authorized key added near the suspected intrusion window.
- Authentication log gaps or journal restarts without a matching package or reboot event.
- Package log showing installation of a tool not present in the approved baseline.

## Pitfalls
- Assuming a missing journal entry means no activity rather than collection loss.
- Trusting shell history at face value; history can be edited or disabled.
- Missing persistence in container runtimes, user systemd units, or nonstandard paths.
- Mounting evidence read-write and altering access times or journal state.

## Output contract
- Findings with artifact path, timestamp, evidence source, and interpretation.
- Persistence inventory covering services, timers, cron, accounts, keys, and modules.
- Timeline of key events with timezone and clock caveats.
- Indicator list and confidence rating plus collection gaps.
