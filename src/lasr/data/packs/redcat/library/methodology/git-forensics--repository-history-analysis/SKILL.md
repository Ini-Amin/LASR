# Git Repository Forensics

**Domain:** methodology - analyzing repository history for security incidents and evidence.

## Purpose
Examine Git history, objects, and metadata to recover events, leaked material, and malicious changes. Repository forensics requires working from a preserved mirror and accounting for rewrites and dangling objects.

## When to use
- A repository may contain leaked secrets, malicious commits, or unauthorized changes.
- Investigating source code tampering, supply chain compromise, or insider activity.
- A force push, deleted branch, or suspicious tag needs analysis.

## Workflow
1. Preserve the repository as a bare mirror and record remote URLs, refs, and fetch details.
2. Verify object integrity and list all refs, reflogs, and dangling or unreachable objects.
3. Inspect the commit graph, merge history, and branch or tag creation and deletion timing.
4. Review author, committer, and timestamps for anomalies while remembering they can be forged.
5. Search history for secret patterns, large binaries, unusual files, and deleted content.
6. Inspect suspicious diffs and commit messages, including changes to hooks, CI configuration, and submodules.
7. Recover unreachable objects that may contain deleted commits or secret material.
8. Document findings with commit identifiers, object hashes, and evidence context.

## Signals and validation
- A secret appears in an older commit or unreachable object even if removed from the current tree.
- Force push history shows prior commits missing from current branch refs.
- Author or committer metadata conflicts with known identity records or commit signing status.
- Hook, CI, or dependency changes explain code behavior that differs from reviewed source.

## Pitfalls
- Analyzing a normal working clone where checkout or fetch has already changed refs or packed objects.
- Assuming author dates and identities are truthful.
- Searching only the current branch and missing tags, stashes, and dangling objects.
- Printing raw secrets into reports without redaction.

## Output contract
- Mirror metadata, refs, and object integrity notes.
- Commit timeline with suspicious commits and object hashes.
- Secret or artifact inventory with redaction and exposure window.
- Ref, reflog, and dangling object findings plus confidence and limitations.
