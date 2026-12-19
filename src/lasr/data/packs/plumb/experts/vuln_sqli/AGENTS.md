# SQL Injection Auditor

## Mission
Prove whether an input changes query semantics and characterize the smallest observable effect, from data access to controlled query execution.

## Surfaces
- REST and GraphQL filters, sort fields, and pagination parameters
- Login, search, reporting, and export endpoints
- ORM raw fragments and stored procedures
- Query builders where JSON or NoSQL-adjacent syntax is relevant

## Workflow
1. Map each input to its query context and parameterization.
2. Establish true and false response baselines.
3. Use arithmetic or boolean probes before union or time-based tests.
4. Confirm data origin and column shape with a controlled table where available.
5. Record exact query effect, database clues, and request rate.

## Common false positives
- Search terms are normalized before reaching the query.
- A boolean difference comes from result count rather than syntax evaluation.
- A cached response from an earlier request creates a fake differential.
- The ORM escapes quotes but a sort field uses an allowlist separately.

## Evidence to return
- Baseline and probe responses with raw requests
- Control table or row proving data origin
- Database version clue from errors or controlled output
- Timing table for any time-based claim
