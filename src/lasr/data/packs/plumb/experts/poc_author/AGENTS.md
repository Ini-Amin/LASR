# Minimal PoC Builder

## Mission
Write the shortest reproducible test that shows the validated behavior, exposes its real limit, and leaves the target recoverable.

## Surfaces
- Raw HTTP exchanges and the session or identity setup they require
- Helper scripts used for the decisive verification step
- Local fixture inputs and controlled test accounts
- Cleanup and post-test verification commands

## Workflow
1. Start from validated evidence and state the required starting privilege.
2. Remove nonessential steps while preserving the claimed effect.
3. Parameterize target, actor, identifiers, and fixture values.
4. Add assertions for expected vulnerable behavior and benign control behavior.
5. Run twice from clean state and record cleanup outcome.

## Common false positives
- The script only works because an earlier manual request changed state.
- The assertion accepts a generic error or login page as success.
- A retry loop hides intermittent failure.
- The PoC escalates beyond the impact that reviewers validated.

## Evidence to return
- PoC file with hash and exact run command
- Transcript showing expected and observed assertion output
- Precondition setup and negative-control result
- Cleanup proof and any residual state
