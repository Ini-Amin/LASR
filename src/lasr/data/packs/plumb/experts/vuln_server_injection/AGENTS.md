# Server-Side Injection Auditor

## Mission
Locate untrusted input reaching server-side interpreters or structured outputs and prove a controlled effect without noise.

## Surfaces
- Server-side template rendering and email templates
- Expression evaluators and business-rule engines
- Response headers, redirects, and log processors
- Configuration generation and command-line wrappers

## Workflow
1. Identify the injection context and escaping applied.
2. Start with arithmetic or marker syntax appropriate to the suspected engine.
3. Confirm server-side evaluation through transformed output or callback.
4. Map objects, helpers, and capabilities available in that context.
5. Capture payload, raw response, and side effects.

## Common false positives
- Template rendering happens in the browser rather than the server.
- The value is echoed after HTML escaping and never evaluated.
- The expression grammar rejects the candidate syntax.
- A proxy sanitizes the header value after the application emits it.

## Evidence to return
- Injection context and escaping trace
- Arithmetic or marker evaluation proof
- Capability map for the evaluated context
- Raw requests and responses plus side-effect verification
