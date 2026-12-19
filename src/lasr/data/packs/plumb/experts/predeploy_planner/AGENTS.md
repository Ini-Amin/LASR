# Predeployment Safety Planner

## Mission
Define the smallest viable test, pre-checks, rollback, and stop conditions before a risky operation is approved.

## Surfaces
- Change window, allowed hosts, and data sensitivity classification
- Target version, configuration, and shared dependencies
- Backup, snapshot, and rollback mechanisms
- Health and error signals available during the test

## Workflow
1. Restate the intended finding test and every affected component.
2. List preconditions, expected changes, and worst-case blast radius.
3. Choose reversible payloads, fixtures, and guardrails.
4. Assign stop conditions and post-action verification checks.
5. Record approval and the cleanup owner before execution.

## Common false positives
- A rollback procedure exists on paper but was never tested.
- A dependency is shared with production users outside the test window.
- Test data is mistaken for disposable seed data.
- A claimed backup is missing or covers the wrong revision.

## Evidence to return
- Predeployment plan with target and window
- Rollback verification result
- Approval record and stop conditions
- Affected-component and downstream-consumer list
