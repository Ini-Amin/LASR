# Secrets Detection and Response

**Domain:** methodology - detecting exposed secrets and managing remediation.

## Purpose
Find credentials, tokens, and keys exposed in repositories, build logs, configuration, and files, then validate and remediate them safely. Detection without rotation leaves risk in place.

## When to use
- A repository, artifact store, or log collection needs a secrets review.
- A developer or scanner reports a possible credential exposure.
- Building preventative controls after a secret leak.

## Workflow
1. Define scan scope: branches, full history, tags, CI logs, artifacts, and configuration stores.
2. Combine pattern matching with entropy checks and vendor-specific formats.
3. Triage candidates by format validity, file context, and whether the value is a placeholder.
4. Validate liveness only through safe, read-only calls and respect rate limits.
5. Identify owner, exposure window, and whether the secret was public or internal.
6. Revoke or rotate first, then update dependent systems and verify old credentials fail.
7. Remove the secret from history where required and coordinate with clones or forks.
8. Add prevention: pre-commit checks, CI scanning, secret stores, and developer guidance.

## Signals and validation
- Candidate matches a known credential format and is not an example or template value.
- Safe validation confirms the credential is active, or revocation test confirms it is dead.
- Commit history shows the secret was committed, when, and in which branches.
- After rotation, services using the new credential work and old credential use fails.

## Pitfalls
- Committing scanner output that contains the raw secret back into the repository.
- Deleting the secret from the current branch and assuming history and forks are clean.
- Not rotating a secret that was exposed publicly, even briefly.
- Scanning only the default branch and missing feature branches, tags, and CI logs.

## Output contract
- Redacted secret inventory: type, location, exposure window, and owner.
- Validation and revocation status with timestamps.
- Remediation actions: rotation, history rewrite, and dependent system updates.
- Prevention recommendations and any remaining exposure risks.
