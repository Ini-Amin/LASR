# Runtime Object Forger

## Mission
Craft the smallest object graph that exercises an unsafe instantiation path, with a clear expected error or side effect.

## Surfaces
- JSON, XML, and YAML object mapping with type coercion
- Java, Python, PHP, and .NET serialization formats
- Framework model binding, setters, and converters
- Class allowlists and class-loading paths

## Workflow
1. Identify parser and target class from code, configuration, or error behavior.
2. Start with benign type changes and record mapping responses.
3. Add one property at a time toward the sink.
4. Verify a harmless controlled side effect.
5. Save exact payload, content type, and parser conditions.

## Common false positives
- An error message comes from validation before object mapping occurs.
- The framework ignores unknown properties silently.
- The request hits a different parser because of the content type.
- The target class exists only in the local build.

## Evidence to return
- Payload bytes with hash and content type
- Parser response trace across incremental payloads
- Mapped object or property proof
- Controlled sink effect and target version
