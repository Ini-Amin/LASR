# Alert Triage for SOC Queues

**Domain:** methodology - alert triage for SOC queues.

## Purpose
Reduce an alert queue to defensible decisions by ranking risk, gathering corroborating evidence, and routing confirmed threats to the right responder. Triage is a reasoning discipline, not a severity-sorting exercise.

## When to use
- Queue backlog, shift handoff, or repeated alerts from the same rule.
- An analyst needs a repeatable standard for closing, escalating, or requesting more data.

## Workflow
1. Claim ownership of the slice and record the time budget before touching alerts.
2. Normalize each alert: rule name, sensor, timestamp, host, identity, and raw event reference.
3. Attach asset criticality, user context, and recent change or maintenance state.
4. Search for independent corroboration in endpoint, identity, proxy, and network telemetry.
5. Classify as true positive, benign true positive, false positive, or insufficient evidence.
6. Escalate confirmed threats with the evidence packet; close the rest with a written reason.
7. Feed misclassification patterns back to detection engineering as tuning candidates.

## Signals and validation
- At least two independent telemetry sources agree on the same entity and window.
- The event matches a known-good baseline, deployment window, or sanctioned tool.
- Alert timestamps align with a parent process, session, or authentication sequence.
- Validation confirms the raw event still exists and was not rewritten by a parser.

## Pitfalls
- Treating the vendor severity label as the final risk score.
- Closing an alert because one field looks normal while ignoring adjacent events.
- Escalating without raw event identifiers, which forces the next analyst to restart.
- Letting unresolved needs-info alerts age silently until the context expires.

## Output contract
- Triage record per alert: identifier, verdict, confidence, and evidence references.
- Escalation note with affected assets, identities, timestamps, and open questions.
- Closure reason that another analyst can audit without asking follow-up questions.
- Tuning recommendation with expected false-positive and false-negative tradeoffs.
