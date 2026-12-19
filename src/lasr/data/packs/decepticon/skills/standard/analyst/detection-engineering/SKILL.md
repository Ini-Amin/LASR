# Detection Engineering

## Purpose
Design, test, and tune detections for authorized environments with measurable coverage and controlled false positives.

## Inputs
- Detection requirements, threat behavior, and existing rule inventory.
- Telemetry sources, schemas, retention, and test data.
- Change control, tuning policy, and security operations contacts.

## Procedure
1. State the behavior, data source, and detection hypothesis; link to an approved requirement.
2. Verify telemetry exists and is parsed correctly; document gaps.
3. Write the rule with explicit scope, thresholds, enrichment, and severity rationale.
4. Test with benign and malicious baseline events in a lab or replay dataset.
5. Measure true positives, false positives, and performance impact; tune with change control.
6. Deploy with an owner, runbook, expiry or review date, and rollback entry.

## Verification signals
- Rule fires on positive test cases and stays quiet on agreed benign scenarios.
- Deployment evidence shows version, reviewer, and rollback path.

## Escalation or false positives
- Revert or disable rules that cause alert storms, performance issues, or high-impact false positives.
- Administrative scripts, backup jobs, scanners, and timezone parsing can create false positives; validate against asset context and recent changes.

## Reference data boundary note
No rule packs, test datasets, or log samples are bundled; use approved local telemetry and rules.
