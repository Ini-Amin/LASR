# DFIR Super-Timeline Pipelines

**Domain:** methodology - building reproducible super-timeline pipelines from multiple evidence sources.

## Purpose
Combine events from disks, memory, logs, and network into one normalized timeline that can be regenerated and audited. A super-timeline is valuable only when provenance and timestamp handling are trustworthy.

## When to use
- Multiple evidence sources must be correlated into a single chronological narrative.
- An investigation needs repeatable parsing and filtering across large datasets.
- Timeline findings will be used in a report, legal review, or detection improvement.

## Workflow
1. Inventory evidence sources, parsers, versions, and expected event counts.
2. Normalize each source through an explicit schema: timestamp, source, host, user, action, object, raw reference.
3. Convert timestamps to UTC while retaining original values and recorded clock offsets.
4. Deduplicate events conservatively, preserving all source references on merged records.
5. Enrich records with asset ownership, criticality, and known-good activity labels.
6. Sort the timeline, then test parser output against known events and expected counts.
7. Produce filtered views for the investigation and record every filter used.
8. Archive pipeline configuration, parser versions, and QA metrics with the dataset.

## Signals and validation
- Event counts reconcile between source extraction, parser output, and final dataset.
- Timestamp ordering is monotonic after UTC conversion, with clock skew documented.
- Known anchor events appear at the expected positions in the timeline.
- Deduplication ratio is plausible and no unique source evidence disappears silently.

## Pitfalls
- Mixing local timestamps and UTC without recording offsets or clock drift.
- Silent parser errors that drop malformed events without reporting counts.
- Merging duplicate records and losing the original source references.
- Presenting a filtered view as the complete timeline without documenting exclusions.

## Output contract
- Pipeline configuration and parser inventory with version identifiers.
- Normalized timeline dataset with source provenance on every record.
- QA report: counts, dedup ratio, timestamp checks, and known failures.
- Investigation views with filter definitions and usage limitations.
