# STIX and TAXII Feed Processing

**Domain:** methodology - ingesting, validating, and operationalizing STIX and TAXII threat intelligence.

## Purpose
Process threat intelligence feeds reliably while controlling quality, duplicates, expiry, and mapping to detection tools. Feed ingestion should be observable and fail safely.

## When to use
- Connecting a TAXII server or STIX bundle feed to a security platform.
- Troubleshooting missing, duplicate, or malformed intelligence objects.
- Mapping STIX indicators into local detection and enrichment workflows.

## Workflow
1. Document feed purpose, provider, collections, authentication method, and polling schedule.
2. Discover collections and retrieve objects with pagination and conditional requests where supported.
3. Parse each object with a STIX-version-aware validator and record errors with object identifiers.
4. Deduplicate by identifier, version, and indicator pattern; retain modification history where useful.
5. Normalize observable patterns and map them to supported local detection types.
6. Apply confidence, validity windows, and valid-until expiry to stored indicators.
7. Quarantine malformed or unsupported objects and alert feed owners on repeated failures.
8. Monitor feed health metrics and review stale or overly broad indicators.

## Signals and validation
- Object counts match expected provider statistics within pagination and filtering limits.
- Validation errors are itemized and do not silently drop entire bundles.
- Duplicate ratio is measured and stable after initial synchronization.
- Expired indicators drop out of detections according to valid-until dates.

## Pitfalls
- Trusting feed indicators without checking confidence, type, and context.
- Ignoring pagination and missing large portions of a collection.
- Storing raw bundles indefinitely without expiry or deduplication.
- Mapping unsupported pattern types into detections that silently never match.

## Output contract
- Feed configuration: collection identifiers, auth handling, schedule, and parser versions.
- Ingestion metrics: objects received, accepted, rejected, deduplicated, expired.
- Indicator mappings and unsupported types list.
- Quarantine records, error logs, and feed health summary.
