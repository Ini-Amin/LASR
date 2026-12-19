# SIEM Event Correlation

**Domain:** methodology - correlating events across telemetry sources for detection.

## Purpose
Build and validate correlations that reveal multi-stage activity across hosts, identities, and time. Good correlation reduces noise while preserving the causal chain that makes an alert actionable.

## When to use
- A multi-source behavior needs a detection rule.
- Existing rules miss attack chains that span endpoint, identity, and network data.
- An analyst is investigating whether seemingly separate alerts belong to one incident.

## Workflow
1. State the behavior or attack chain to detect and the security question it answers.
2. Identify required data sources, entities, and fields for each stage.
3. Define join keys such as identity, host, session, hash, or IP with clear time windows.
4. Account for clock skew, ingestion delay, and event ordering in window logic.
5. Add context and suppression for known-good activity, maintenance, and scanning.
6. Backtest against historical data and measure true positives, false positives, and volume.
7. Document required parser mappings and dependencies before deployment.
8. Deploy in monitor mode, review alerts, then tune thresholds and enable response actions.

## Signals and validation
- Correlated alerts contain the full chain with consistent entity identifiers.
- Backtest finds known incidents and produces a manageable false-positive rate.
- Event ordering in sample alerts is plausible after clock and ingestion delay adjustments.
- Missing-source tests show the rule degrades safely rather than generating false alarms.

## Pitfalls
- Join explosions that create alert storms from one high-volume source.
- Assuming field names or value formats are consistent across data sources.
- Time window logic that breaks with ingestion delay or timezone differences.
- Correlating without baseline knowledge and alerting on routine administrative activity.

## Output contract
- Correlation rule specification with data sources, joins, windows, and logic.
- Historical test results: matches reviewed, true and false positives, volume estimate.
- Parser and field mapping requirements and known data-quality limitations.
- Deployment notes, suppression list, tuning plan, and owner.
