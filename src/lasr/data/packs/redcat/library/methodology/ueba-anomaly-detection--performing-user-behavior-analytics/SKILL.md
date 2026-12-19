# User Behavior Anomaly Detection

**Domain:** methodology - performing user and entity behavior analytics.

## Purpose
Detect risky deviations by modeling identity behavior against role, peer group, and historical baselines. UEBA outputs need context to separate rare-but-benign from risky activity.

## When to use
- Building or reviewing behavior-based detections for identity risk.
- Investigating account compromise, insider activity, or unusual access patterns.
- Triaging behavior analytics alerts that lack explanation.

## Workflow
1. Inventory identities, roles, peer groups, and privileged accounts.
2. Select features tied to risk: access volume, new resources, off-hours activity, geographic anomaly, data movement, privilege use.
3. Define baseline windows and handle seasonality, on-call schedules, and role changes.
4. Build peer groups of sufficient size and comparable function.
5. Choose scoring or threshold approaches and validate against historical labeled cases.
6. Review alerts with context from resource sensitivity, session data, and change records.
7. Tune features and thresholds to improve precision; monitor model drift.
8. Document explanations and privacy handling for monitored identities.

## Signals and validation
- Alert hits cluster around specific identities and behaviors that have a plausible security explanation.
- Baseline verification shows normal variation is excluded or explained by context.
- Historical test data shows the model catches known suspicious cases without overwhelming volume.
- Drift monitoring flags shifts in baseline or score distribution.

## Pitfalls
- Adding too many features so that no behavior stands out clearly.
- Ignoring shared accounts, service accounts, and scheduled processes that distort baselines.
- Treating every deviation as malicious and burdening analysts with unexplainable scores.
- Failing to account for role changes, travel, or organizational events.

## Output contract
- Feature list, peer group definitions, and baseline windows.
- Model or threshold configuration with validation results.
- Triaged alerts with context, confidence, and disposition.
- Tuning history, drift findings, and privacy or monitoring constraints.
