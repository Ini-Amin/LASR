# Timeline Reconstruction

## Purpose
Build a defensible incident timeline from multiple sources with normalized time, source confidence, and explicit gaps.

## Inputs
- Approved evidence sources, case questions, and time window.
- Timestamp metadata, timezone records, and clock offset notes.
- Analysis workspace and evidence storage.

## Procedure
1. Define the questions and required entities, systems, and time window.
2. Inventory sources and record extraction method, hash, timezone, and clock reliability.
3. Normalize timestamps to coordinated universal time; preserve raw time and annotate offsets or uncertainty.
4. Load events into a single working timeline and deduplicate repeated telemetry.
5. Tag each event with source, entity, confidence, and relevance; link to raw evidence.
6. Review sequences for contradictions, gaps, and alternate explanations; document conclusions and limitations.

## Verification signals
- Each timeline entry links to source evidence and shows raw and normalized time.
- Sequence claims survive independent review against source excerpts.

## Escalation or false positives
- Escalate contradictions involving critical events, missing time windows, or suspected timestamp manipulation.
- Log ingestion delay, daylight-saving transitions, and unsynchronized hosts can create false positives; cross-check clock offsets and multiple sources.

## Reference data boundary note
No timeline datasets, parsers, or sample evidence are bundled; use approved local exports.
