# Threat Intelligence Enrichment

**Domain:** methodology - automating context enrichment for indicators and observables.

## Purpose
Attach reliable, time-stamped context to observables so analysts and detections can act on them. Enrichment pipelines must handle failures, caching, rate limits, and data sensitivity.

## When to use
- Building or reviewing an automated enrichment pipeline for alerts or indicators.
- An analyst needs context on domains, IP addresses, hashes, or certificates at scale.
- Enrichment results look stale, inconsistent, or untrustworthy.

## Workflow
1. Define supported observable types and the enrichment fields each consumer needs.
2. Normalize observables and validate type before sending lookups.
3. Configure source clients with authentication, timeouts, retries, and rate limits.
4. Cache results with request timestamp, TTL, and source version.
5. Fan out lookups across DNS, registration, certificate, ASN, reputation, and sandbox sources as appropriate.
6. Normalize outputs and attach source, timestamp, and confidence to each field.
7. Handle partial failures without blocking the pipeline; record error reasons.
8. Review for sensitive observables that should not leave the environment and enforce policy.

## Signals and validation
- Enrichment success rate and error rate are tracked per source.
- Returned values carry timestamps and do not exceed configured TTL.
- Cross-source results correlate or conflicting data is flagged for review.
- Cache hits reduce API calls without serving expired data beyond policy.

## Pitfalls
- Sending internal hostnames, usernames, or private data to public services without review.
- Exhausting API quotas because caching and backoff are missing.
- Presenting stale or conflicting results as current fact.
- Letting one failing source stall enrichment for all observables.

## Output contract
- Enriched observable records with source provenance, timestamp, and confidence.
- Pipeline metrics: success, errors, cache hits, rate-limit events.
- Failure log with retry outcomes and skipped lookups.
- Data-handling notes for sensitive observables.
