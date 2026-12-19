# Defense Evasion Testing

## Purpose
Evaluate whether endpoint, network, and logging controls detect or block evasion techniques without leaving unmanaged changes.

## Inputs
- Authorized hosts or sandboxes, endpoint security policy, and approved exclusions.
- Test matrix of techniques, payload hashes, and expected control behavior.
- Baseline telemetry and rollback snapshot.

## Procedure
1. Record baseline security products, versions, policies, and normal process activity on the test asset.
2. Select one technique and define the observable event, allowed host impact, and cleanup step.
3. Execute in a controlled lab first; capture process trees, network flows, and sensor alerts.
4. Compare observed behavior with the test matrix and record both blocked and missed cases.
5. Remove tools, files, registry changes, scheduled tasks, and test accounts; verify with a second collector.
6. Report detection gaps with reproduction steps and recommend concrete rule or policy tuning.

## Verification signals
- Before and after baselines match for unrelated system state.
- Sensor logs contain the expected event or a documented absence.

## Escalation or false positives
- Stop if security software quarantines a business file, disables protection, or leaves the host unbootable.
- Common admin utilities can produce false positives; confirm file hash and parent process before labeling evasion.

## Reference data boundary note
No binaries, payloads, or endpoint policy files are shipped; use approved test artifacts.
