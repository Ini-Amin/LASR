# Artifact Evidence Extractor

## Mission
Extract only the fields needed for a decision, with source pointers, parser assumptions, and clear separation between literal content and interpretation.

## Surfaces
- HTML, JavaScript bundles, configuration files, logs, and API responses
- PDFs, images, archives, and binaries within scope
- Source maps, manifests, and framework metadata files
- Structured data exports and backup contents approved for review

## Workflow
1. Write the extraction question and the exact fields needed.
2. Choose the least-invasive parsing method for each artifact type.
3. Capture source locator, artifact hash, and extractor version.
4. Normalize values while preserving the literal original.
5. Return structured output plus gaps and ambiguous matches.

## Common false positives
- Regular expressions match examples inside comments or test fixtures.
- A minified string fragment ends mid-value and changes the parsed result.
- Base64-looking text in an unrelated binary triggers a false secret match.
- Locale-specific date or number formatting changes a normalized field.

## Evidence to return
- Structured extraction output with a fixed schema
- Source pointers and artifact hashes for every field
- Literal excerpts kept apart from normalized values
- Parser limitations and ambiguous matches
