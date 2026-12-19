# SIEM Log Analysis

**Domain:** methodology - investigating security questions with SIEM log data.

## Purpose
Answer investigative questions using SIEM data while validating data quality and avoiding query-driven mistakes. Findings must be reproducible from documented queries and raw events.

## When to use
- An analyst needs to investigate an alert, host, identity, or time window in SIEM data.
- Data quality or parser issues may affect conclusions.
- Building evidence for escalation or reporting from aggregated logs.

## Workflow
1. Clarify the investigative question, time window, and relevant entities.
2. Check index coverage, retention, and parser health for required sources.
3. Start with aggregate queries to understand volume and distribution before filtering narrowly.
4. Pivot on entities such as user, host, address, process, or hash across sources.
5. Inspect raw events for a sample of hits to verify field meanings and parser behavior.
6. Build a timeline and compare against known baselines or change records.
7. Document queries, data gaps, and alternative explanations for observed patterns.
8. Summarize findings with evidence references and follow-up questions.

## Signals and validation
- Parser errors, missing fields, or skewed event counts appear before conclusions are drawn.
- Findings persist when querying raw events instead of relying only on dashboards.
- Anomalies align with changes in volume, retention, or ingestion rather than only behavior.
- Related sources independently support the same entity and time window.

## Pitfalls
- Running overly broad queries and misreading sampling or truncation as absence of activity.
- Trusting dashboards that hide data-quality problems or outdated mappings.
- Forgetting index retention limits and concluding an event never happened.
- Timezone confusion between query display, raw event timestamps, and incident records.

## Output contract
- Query log with indexes, time ranges, filters, and result counts.
- Findings with raw event samples and evidence references.
- Data quality and coverage limitations affecting confidence.
- Follow-up queries or evidence requests needed to close open questions.
