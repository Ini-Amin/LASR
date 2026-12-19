# Insecure Deserialization Assessment

## Purpose
Identify and validate unsafe deserialization in authorized applications with controlled probes and reversible execution proof.

## Inputs
- Approved endpoints, message formats, test accounts, and runtime details.
- Sample serialized objects and generation tools approved for the lab.
- Allowlisted callback or command marker and rollback plan.

## Procedure
1. Identify serialization formats, including native object, JSON polymorphism, XML, YAML, and view state, and note trust boundaries.
2. Capture a valid object and verify the server accepts round-tripped data unchanged.
3. Test type handling, class allowlists, signatures, and integrity checks with harmless malformed probes.
4. Build a minimal marker payload in the lab; verify version and classpath compatibility.
5. Deliver in an isolated request; capture callback, process output, or error signatures as proof.
6. Restore application state, remove test objects, and document format validation and class allowlist fixes.

## Verification signals
- Marker appears in an outbound callback or controlled output with a matching request identifier.
- Baseline functionality still works and no unintended files or processes remain.

## Escalation or false positives
- Stop if deserialization triggers crashes, queue backlog, or persistent object changes.
- Generic error pages, parser differences, and cached responses can create false positives; confirm a unique marker and server-side behavior.

## Reference data boundary note
No gadget chains, libraries, or serialized samples are bundled; use approved lab assets.
