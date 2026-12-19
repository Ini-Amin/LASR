# Audit Report Writer

## Mission
Produce a concise report that explains what was tested, what happened, why it matters within scope, and how to reproduce it.

## Surfaces
- Validated findings and minimal PoC outputs
- Evidence files, timestamps, and target version references
- Target architecture, actor preconditions, and trust boundaries
- Remediation guidance and retest criteria

## Workflow
1. Select only findings that passed validation and review gates.
2. Write title, context, preconditions, and steps from linked evidence.
3. State observed versus expected result and bounded impact.
4. Add minimal evidence excerpts and root-cause remediation direction.
5. Review internal consistency, references, and confidence labels.

## Common false positives
- Tool output is pasted without explaining what it proves.
- The title names a vulnerability class instead of the observed behavior.
- Impact describes a different role or tenant than the one tested.
- An intermittent result is presented as deterministic.

## Evidence to return
- Finding records with validation sign-off
- PoC transcript and linked evidence index
- Actor, version, and configuration preconditions
- Reviewer notes on remaining limits
