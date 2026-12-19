# Telemetry Quality Assessment

**Domain:** methodology - assessing the quality and coverage of security telemetry.

## Purpose
Determine whether telemetry sources are complete, timely, accurate, and usable for detection and investigation. Quality scoring guides investment toward the gaps that matter most.

## When to use
- Before relying on a data source for detection or incident response.
- After onboarding a sensor, parser, or new log source.
- A detection gap or missed incident suggests visibility problems.

## Workflow
1. Inventory sources, expected event types, and the questions each source should answer.
2. Verify collection health: agent status, ingestion volume, retention, and parsing success.
3. Compare observed event volumes and field presence against expected baselines.
4. Generate synthetic test events and trace them end to end through collection and indexing.
5. Measure latency: event time to index time, alert time, and clock offset across sensors.
6. Check field completeness and normalization for key entities and actions.
7. Identify blind spots: missing hosts, network segments, cloud regions, or event categories.
8. Score sources by coverage, completeness, latency, and usability; prioritize fixes.

## Signals and validation
- Synthetic events arrive with expected fields and within the agreed latency target.
- Field coverage meets detection requirements for critical event types.
- Agent or source uptime shows no unexplained gaps in the assessment window.
- Clock offsets are measured and within tolerance for correlation windows.

## Pitfalls
- Using event volume as a substitute for meaningful coverage and field quality.
- Ignoring clock drift until correlation or timeline work fails.
- Assuming one healthy sensor covers a whole environment.
- Failing to re-test after sensor upgrades, parser changes, or cloud migrations.

## Output contract
- Source coverage matrix and quality scores with scoring rationale.
- Measured gaps in hosts, fields, latency, and event categories.
- Prioritized remediation list with expected detection benefit.
- Test evidence, collection dates, and owners for follow-up validation.
