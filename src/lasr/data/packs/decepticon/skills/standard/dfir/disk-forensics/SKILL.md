# Disk Forensics

## Purpose
Image and examine storage media for authorized investigations while preserving original evidence and defensible findings.

## Inputs
- Authorized device or image, write blocker, acquisition tool, and destination storage.
- Case metadata, chain-of-custody form, and hash log.
- Filesystem and operating system details when available.

## Procedure
1. Document device identity, capacity, connections, and condition; photograph or record labels if approved.
2. Attach through a write blocker and create a forensic image with verified tool version and settings.
3. Hash source and image, record both values, and store the original in controlled custody.
4. Analyze the working copy: partition table, filesystem, deleted entries, metadata, and timelines.
5. Extract relevant artifacts such as browser data, logs, executables, archives, and recent files.
6. Reconcile findings with other evidence, hash extracted artifacts, and write a limitations section.

## Verification signals
- Source and image hashes match the custody record and the working copy remains unaltered.
- Each finding identifies file path, inode or offset, and hash where applicable.

## Escalation or false positives
- Escalate read errors, encryption blockers, or suspected evidence tampering.
- Filesystem journal replay, prefetch timestamps, and timezone confusion can create false positives; validate with multiple artifacts and timezone records.

## Reference data boundary note
No disk images, forensic suites, or artifact databases are bundled; use approved local tools and evidence.
