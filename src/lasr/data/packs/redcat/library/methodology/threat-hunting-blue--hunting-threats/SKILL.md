# Proactive Threat Hunting

**Domain:** methodology - hypothesis-driven threat hunting in existing telemetry.

## Purpose
Find undiscovered malicious activity by testing explicit hypotheses against telemetry, baselining normal behavior, and turning results into durable detections. Hunting is not browsing dashboards until something looks odd.

## When to use
- New threat intelligence suggests a technique that existing rules may miss.
- A detection gap or incident review points to unmonitored behavior.
- Scheduled hunting needs a structured process and measurable outcomes.

## Workflow
1. Form a hypothesis from intelligence, an attack technique, or an observed anomaly.
2. Identify the telemetry sources, fields, and time window needed to test it.
3. Establish the baseline for normal behavior in the relevant environment and user group.
4. Write queries that surface the behavior and variants, not just one tool artifact.
5. Run the hunt and triage hits with context from endpoint, identity, and network data.
6. Pivot on confirmed or suspicious findings to determine scope and related activity.
7. Document negative results, query performance, and any data gaps discovered.
8. Convert validated findings into detections or close with a written rationale.

## Signals and validation
- Hits form a coherent story with supporting evidence across time and sources.
- The observed pattern is distinct from the baseline and not explained by known administration.
- Results reproduce when the query is rerun and reviewed by a second analyst.
- A resulting detection triggers on historical malicious samples and stays quiet on baseline data.

## Pitfalls
- Hunting without a written hypothesis and mistaking exploratory queries for a hunt.
- Confirmation bias that labels normal activity as suspicious to justify effort.
- No baseline, producing findings that are really just unfamiliar routine behavior.
- Failing to feed confirmed findings back into detection engineering.

## Output contract
- Hypothesis, data sources, time window, and query text.
- Findings with evidence references, confidence, and scope assessment.
- Detection candidates or tuning requests with test results.
- Data gaps or telemetry issues encountered and follow-up actions.
