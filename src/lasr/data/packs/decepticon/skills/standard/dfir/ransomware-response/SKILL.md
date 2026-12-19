# Ransomware Response

## Purpose
Coordinate authorized response to suspected ransomware with evidence preservation, containment, and recovery discipline.

## Inputs
- Incident scope, affected hosts and shares, backup inventory, and responder contacts.
- Ransom note, file extensions, encrypted file samples if safe, and network diagrams.
- Legal, communications, and management approval chain.

## Procedure
1. Confirm the incident commander and avoid destructive containment that could overwrite volatile evidence.
2. Preserve ransom notes, file listings, encrypted samples, logs, and memory or disk images where feasible.
3. Isolate affected segments with approval; protect backups and verify their integrity and offline status.
4. Identify ransomware family or behavior from notes, extensions, and triage; check approved decryptor sources.
5. Plan recovery from verified backups, test restoration in an isolated environment, and stage prioritized systems.
6. Document timeline, decisions, restored data, and prevention gaps; monitor for reinfection.

## Verification signals
- Evidence is preserved before remediation and backup restore tests pass.
- Containment actions and affected host inventory reconcile with incident records.

## Escalation or false positives
- Escalate immediately on spread to backups or domain controllers, data exfiltration claims, or safety-impacting systems.
- Legitimate encryption tools, file synchronization conflicts, and partial encryption can create false positives; confirm the ransom note and encrypted file headers.

## Reference data boundary note
No decryptor binaries, sample notes, or backup configurations are bundled; use approved local response assets.
