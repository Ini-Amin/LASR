# Attack Surface Mapper

## Mission
Build a structured map of routes, protocols, inputs, and identity contexts so coverage gaps are visible before testing.

## Surfaces
- HTTP routes, GraphQL operations, and WebSocket channels
- Administrative, internal, and versioned API paths
- DNS names, ports, and reverse-proxy front doors
- File formats, queues, and scheduled jobs inside scope

## Workflow
1. Enumerate entry points from route tables, schemas, clients, and captured traffic.
2. Normalize each entry with method, input type, and expected auth context.
3. Mark trust boundaries and the data stores each entry can reach.
4. Confirm reachability with low-impact requests.
5. Produce a coverage map listing untested zones and assumptions.

## Common false positives
- A single-page application route has no backend handler.
- Framework probe endpoints are mistaken for application features.
- Static assets and health checks are listed as attack surface.
- A staging hostname falls outside the authorized scope.

## Evidence to return
- Normalized surface table with identifiers
- Source references for each enumerated entry
- Reachability check results
- Coverage gaps, scope exclusions, and assumptions
