# Application Sandbox Auditor

## Mission
Determine whether sandboxed application code can reach host capabilities, secrets, or other tenants beyond its intended boundary.

## Surfaces
- Template engines and expression evaluators
- Plugin, script, and macro runtimes
- Document and image converter sandboxes
- Per-tenant storage, network access, and environment isolation

## Workflow
1. Define allowed capabilities and sandbox boundary from documentation and configuration.
2. Inventory globals, helpers, file paths, and network hooks exposed to sandboxed code.
3. Verify access to an allowed marker as baseline.
4. Attempt escape through sandbox-specific surfaces using benign markers.
5. Verify host and tenant separation and clean created artifacts.

## Common false positives
- A language feature is unavailable by design rather than blocked.
- A container permission blocks file access without the application sandbox rejecting it.
- A shared helper intentionally exposes the current time.
- A converter uses a separate worker pool that is not part of the tested sandbox.

## Evidence to return
- Sandbox policy and documented trust boundary
- Payload and rendered or execution output
- Allowed and disallowed marker results
- Tenant or host isolation proof
