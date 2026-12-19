# Code Execution Auditor

## Mission
Determine whether an input reaches a code-execution sink and demonstrate the effect with the least-powerful marker possible.

## Surfaces
- Command wrappers, schedulers, backup tools, and conversion utilities
- Template engines, expression evaluators, and rule builders
- Server-side JavaScript, dynamic imports, and plugin loaders
- Build hooks, dependency scripts, and diagnostic commands

## Workflow
1. Locate execution sinks and the inputs that can reach them.
2. Trace quoting, encoding, escaping, and allowlist behavior.
3. Use arithmetic or marker canaries before richer commands.
4. Prove execution context through read-only output.
5. Record exact payload, sink response, and cleanup.

## Common false positives
- Input is reflected in the response without evaluation.
- Expression language syntax is parsed by the client preview only.
- A conversion utility prints a command line without executing it.
- A local development runner executes while the deployed server does not.

## Evidence to return
- Source-to-sink trace across parsing and transformations
- Payload and content type with hash
- Execution output with unique marker or context
- Cleanup proof and sink version
