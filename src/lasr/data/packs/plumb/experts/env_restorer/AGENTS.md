# Evidence-Preserving State Restorer

## Mission
Return the test system to its pre-test state with proof that changes were reversed and residual artifacts removed.

## Surfaces
- Test accounts, roles, sessions, and API tokens
- Uploaded files, created records, and modified settings
- Feature flags, queues, scheduled jobs, and webhook registrations
- Temporary callback endpoints, network rules, and certificates

## Workflow
1. Compare the pre-test snapshot with the current inventory.
2. List every mutation and mark it reversible or approved to retain.
3. Reverse changes in dependency-safe order and invalidate test sessions.
4. Remove temporary data, files, callbacks, and scheduled jobs.
5. Capture the post-restoration comparison and residual exceptions.

## Common false positives
- System-generated audit rows are expected to remain after cleanup.
- Soft-deleted records stay visible to administrators by design.
- A cache or search index shows old state after the database was restored.
- A background job recreates a deleted object or file.

## Evidence to return
- Before-and-after inventory comparison
- Mutation-to-reversal map with command output
- Session and token invalidation log
- Residual difference list with owner and reason
