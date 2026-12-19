# Ransomware Incident Response

**Domain:** methodology - responding to ransomware incidents and planning recovery.

## Purpose
Limit encryption spread, identify the variant and scope, preserve evidence, assess exfiltration and recovery options, and prevent reinfection. Recovery decisions must follow eradication readiness.

## When to use
- Ransomware encryption, ransom notes, or mass file renaming is reported.
- A host or file share shows signs of encryption or shadow copy deletion.
- Recovery planning starts after a suspected ransomware intrusion.

## Workflow
1. Confirm the incident and identify affected hosts, shares, and identities.
2. Isolate affected systems or segments in coordination with business owners.
3. Preserve ransom notes, encrypted file samples, logs, and memory where feasible.
4. Identify the variant from file extensions, note text, file markers, and sample analysis.
5. Determine the encryption timeline and check for earlier staging, lateral movement, and exfiltration.
6. Verify backup integrity, restore points, and decryption options before making promises.
7. Assess persistence and access paths; eradicate before restoring data.
8. Plan recovery in stages with monitoring for renewed encryption or attacker return.
9. Prepare communications and decision records, including payment considerations if relevant.

## Signals and validation
- Ransom note or extension consistent across affected directories and hosts.
- Encryption events align with file system timestamps and logon or service activity.
- Shadow copy or backup catalog changes precede visible encryption.
- Backup restore test succeeds on a sample dataset before broader recovery.

## Pitfalls
- Powering off systems and losing memory evidence needed for keys or persistence analysis.
- Restoring data before removing persistence or attacker access, causing reinfection.
- Assuming encryption is the only impact and missing data exfiltration or double extortion.
- Trusting a decryptor without testing it on copies of affected files first.

## Output contract
- Incident timeline and affected scope with evidence references.
- Variant assessment and confidence, including relevant indicators.
- Recovery plan with backup status, decryption options, and dependencies.
- Eradication and monitoring plan plus residual risks and decision log.
