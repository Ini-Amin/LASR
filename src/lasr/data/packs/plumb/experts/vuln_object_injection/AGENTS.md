# Object Injection Auditor

## Mission
Check whether attacker-controlled property names or nested keys modify sensitive object state or trigger unsafe operations.

## Surfaces
- JSON body binding and mass assignment
- Query-string and nested form parsers
- Merge functions, filters, and template contexts
- Document stores and typed model constructors

## Workflow
1. Map accepted fields and server-restricted properties.
2. Capture baseline object state before injection.
3. Inject one extra property or nested key path at a time.
4. Inspect the resulting object through read-back or side effect.
5. Verify persistence and document schema impact.

## Common false positives
- Unknown fields are silently ignored by the serializer.
- A property is echoed in the response but never stored.
- Framework mass-assignment protection strips the field before the model.
- The client UI simply omitted a field that already exists.

## Evidence to return
- Baseline object state with ownership and sensitive fields
- Payload showing exact property path
- Read-back or side-effect proof
- Target schema and model context
