# SOC Alert Tuning

**Domain:** methodology - tuning detection rules to improve signal quality.

## Purpose
Reduce false positives and alert fatigue without hiding real threats. Tuning changes are measured, tested, versioned, and reversible.

## When to use
- A rule generates high volume or repeated false positives.
- Analysts report missing context, duplicate alerts, or noisy thresholds.
- Post-incident review shows a rule failed to distinguish benign from malicious activity.

## Workflow
1. Select a rule and measure current volume, true positives, false positives, and response cost.
2. Sample alerts across high-volume periods and classify causes: threshold, parser, environment, or logic.
3. Define the desired behavior and the risk of losing true positives if the rule changes.
4. Design the narrowest change: threshold, exclusion, field condition, enrichment, or severity.
5. Backtest against historical data and compare before and after results.
6. Stage the change in monitor mode and review with analysts for an agreed period.
7. Deploy with version control, owner, review date, and rollback plan.
8. Record metrics and schedule a follow-up review.

## Signals and validation
- False-positive rate drops while known true-positive samples still trigger.
- Alert count decreases without a corresponding rise in missed incidents or analyst complaints.
- Exclusion conditions are specific and documented with a reason.
- Rollback restores prior behavior cleanly.

## Pitfalls
- Suppressing an entire category to solve a narrow false-positive pattern.
- Allowlisting values without expiry or owner, creating future blind spots.
- Tuning without measuring effect on true positives.
- Deploying changes during an active incident without change control.

## Output contract
- Tuning proposal with problem statement, sample evidence, and proposed change.
- Before and after metrics with backtest and staged-monitoring results.
- Version-controlled rule change, owner, review date, and rollback instructions.
- Analyst feedback notes and follow-up review item.
