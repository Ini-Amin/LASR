# Active Directory Compromise Investigation

**Domain:** ad-attacks - investigating and scoping Active Directory compromise.

## Purpose
Determine how an adversary obtained and used domain privileges, what persistence exists, and what must be reset. Focus on authentication anomalies, replication abuse, directory modifications, and trust relationships.

## When to use
- Credential theft, lateral movement, or domain-wide impact is suspected.
- A domain controller or privileged account may be compromised.
- Post-incident review must establish the scope of directory persistence.

## Workflow
1. Preserve domain controller logs, directory service databases, and relevant endpoint evidence.
2. Inventory domain controllers, replication topology, trusts, and privileged groups.
3. Review authentication events for anomalies: logon types, ticket encryption, service ticket patterns, failures.
4. Inspect directory replication rights and ACL changes for unauthorized DCSync-capable principals.
5. Check object changes: adminSDHolder, SIDHistory, GPO links, new accounts, service principal names.
6. Review krbtgt password history and reset count relative to suspected ticket forgery windows.
7. Correlate endpoint logon sessions with directory events to trace lateral movement paths.
8. Assess persistence in trusts, federation, certificate services, and directory synchronization.
9. Produce containment actions sequenced to avoid re-compromise during credential resets.

## Signals and validation
- Directory replication access from a host that is neither a domain controller nor a sanctioned tool.
- Service ticket requests using anomalous encryption types or for accounts with unusual SPNs.
- Authentication events that reference logon sessions absent from endpoint security logs.
- Unexplained membership changes in privileged groups or ACL edits on domain root objects.

## Pitfalls
- Resetting the krbtgt account once and assuming forged tickets are immediately invalid.
- Examining only domain controller logs while ignoring member server and identity telemetry.
- Missing trust keys, delegated rights, and directory synchronization accounts as persistence paths.
- Treating a single anomalous event as proof without checking baseline administration activity.

## Output contract
- Compromise timeline with directory, endpoint, and identity evidence references.
- Affected principals, computers, groups, trusts, and persistence mechanisms.
- Confidence-rated findings and unresolved questions.
- Ordered containment and recovery steps with dependencies and verification checks.
