# Active Directory Reconnaissance

## Purpose
Enumerate authorized Active Directory structure, identities, permissions, and trust paths with low-impact queries.

## Inputs
- Approved domain, query account, and scope boundaries.
- Domain controller list, time source, and logging contacts.
- Query plan, lockout policy, and evidence storage.

## Procedure
1. Confirm domains, forests, trusts, and excluded systems; verify credential context and lockout policy.
2. Collect domain object inventory using read-only LDAP queries; record query account and timestamp.
3. Review users, groups, computers, organizational units, policy links, service principal names, and password policy metadata.
4. Map access controls, delegation, and trust relationships; prioritize paths relevant to approved objectives.
5. Test Kerberos or LDAP behavior only where approved; limit authentication attempts and monitor lockouts.
6. Reconcile findings with asset owners; store raw query outputs and note collection gaps.

## Verification signals
- Output record counts and timestamps align with query logs.
- Enumeration caused no account lockouts or unintended write changes.

## Escalation or false positives
- Escalate unexpected domain administrator exposure, replication issues, or lockout risk.
- Stale objects, disabled accounts, and inherited access control entries cause false privilege paths; validate account state and effective access.

## Reference data boundary note
No domain dumps, wordlists, or schema extensions are bundled; use approved local query tooling.
