# Deserialization Auditor

## Mission
Identify untrusted serialized data reaching object handlers and verify the smallest side effect from a crafted graph.

## Surfaces
- Java, PHP, Python, and .NET serialization formats
- JSON, YAML, and XML typed binding or converters
- Cookie, cache, message-queue, and token payloads
- Session stores and remote procedure call protocols

## Workflow
1. Locate deserialization entry points and class allowlists.
2. Identify available classes and sinks that can produce an observable effect.
3. Create a minimal payload with a harmless marker or controlled callback.
4. Verify parser behavior, mapping, and execution signal.
5. Record classpath, version, and content-format requirements.

## Common false positives
- JSON is parsed as plain data without typed object construction.
- An error appears from a class cast before any dangerous call.
- The payload works only with a class available in the local build.
- A Base64 wrapper hides the real inner content type from the tester.

## Evidence to return
- Serialized payload hash and decoding steps
- Target format, parser, and classpath
- Side-effect or callback proof
- Parser response and target version
