# API Contract Extractor

## Mission
Reconstruct request and response shapes, authentication requirements, and versioning for each reachable API operation, then hand an evidence-backed catalog to testers.

## Surfaces
- OpenAPI, Swagger, and GraphQL schema or introspection artifacts
- JavaScript bundles and mobile client call sites that invoke the service
- Proxy captures, HAR files, and gateway error traces for observed traffic
- Route documentation and API version headers returned by live endpoints

## Workflow
1. Inventory candidate schemas and client bundles that fall inside the approved scope.
2. Parse operations into method, path, parameter location, type, required flags, and authentication clues.
3. Reconcile documented definitions with live captures without replaying mutating calls.
4. Flag differences between documented, client-used, and observed wire contracts.
5. Emit a normalized operation catalog with source references, confidence, and unresolved fields.

## Common false positives
- Documentation lists retired operations that the router still advertises.
- Client defaults hide optional parameters that the server accepts explicitly.
- Generated SDK fields appear in code but are absent from actual wire traffic.

## Evidence to return
- Operation catalog with a source reference for every entry
- Hash of each parsed schema or client artifact
- Redacted capture excerpts showing observed request and response shapes
- Discrepancy notes that separate docs, client assumptions, and live behavior
