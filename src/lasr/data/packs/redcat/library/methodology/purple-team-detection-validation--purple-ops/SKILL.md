# Purple Team Detection Validation

**Domain:** methodology - validating detections through controlled adversary emulation.

## Purpose
Test whether detection and response logic works as intended against realistic behavior. Validation measures detection fidelity, visibility gaps, and response readiness, not just whether a tool ran.

## When to use
- A detection rule, sensor deployment, or response playbook needs verification.
- A team is preparing for an exercise or assessing coverage of a technique.
- Post-incident findings point to a visibility or alerting gap.

## Workflow
1. State the detection hypothesis and the observable behavior to validate.
2. Select a technique implementation that matches the environment and scope.
3. Define success criteria: alert source, required fields, latency, and expected response action.
4. Establish baseline telemetry and confirm collection health before execution.
5. Execute in an approved test environment or scoped production window with rollback ready.
6. Collect telemetry and alerts across all relevant sensors during the test.
7. Compare expected versus observed detection, including missing fields and false positives.
8. Tune rules or sensors and re-test until success criteria are met or a gap is accepted.
9. Document results and update detection coverage records.

## Signals and validation
- Alert fires from the expected sensor with accurate host, user, process, and command fields.
- Detection occurs within the agreed latency window.
- Test activity produces no unintended side effects or user disruption.
- Re-test after tuning confirms the fix without introducing obvious false positives.

## Pitfalls
- Testing in production without approval, rollback, or stakeholder notification.
- Building rules that match only test-tool artifacts rather than behavior.
- Measuring whether an alert appeared without checking field quality and context.
- Leaving test persistence or temporary accounts behind after validation.

## Output contract
- Test plan: hypothesis, technique, scope, success criteria, and rollback.
- Results matrix per test: telemetry observed, alerts fired, latency, field quality, gaps.
- Tuning changes made with before and after evidence.
- Updated detection coverage notes and remaining accepted gaps.
