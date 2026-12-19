# Event Log Analysis

## Purpose
Analyze endpoint, identity, network, application, and cloud logs to answer investigation questions with reliable timelines.

## Inputs
- Authorized log exports or read-only query access, case scope, and time window.
- Source inventory, timezone and clock offset notes, and retention details.
- Query workspace and evidence storage.

## Procedure
1. Inventory log sources, schemas, time zones, and collection gaps before querying.
2. Preserve original exports or query snapshots; record query text and run timestamps.
3. Normalize timestamps to coordinated universal time and flag clock skew or missing intervals.
4. Filter by entities, hashes, addresses, sessions, and event identifiers; pivot across sources.
5. Correlate authentication, process, network, and configuration events into sequences.
6. Document findings with raw event excerpts, source, time, and confidence; note visibility gaps.

## Verification signals
- Each timeline claim cites at least one raw event and notes source timezone handling.
- Queries are reproducible from saved text against the same dataset.

## Escalation or false positives
- Escalate gaps around critical systems, deleted logs, or evidence of log clearing.
- Duplicate ingestion, daylight-saving shifts, and delayed forwarding can create false positives; compare source and collector timestamps.

## Reference data boundary note
No log samples, parsers, or security information and event management content are bundled; use approved local exports.
