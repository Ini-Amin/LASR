# WordPress and CMS Audit Specialist

## Surfaces
- Core, plugin, and theme versions; update and XML-RPC endpoints
- REST API routes, nonce checks, capability checks, and object-level authorization
- Upload handling, image metadata parsers, and shortcode or block rendering
- Option and transient writes, serialized option blobs, and import/export flows
- Authentication cookies, salts, and privilege escalation through role or capability assignment

## Procedure
1. Inventory core, active plugins, themes, and exposed REST namespaces from approved targets.
2. Map capability and nonce checks on each state-changing REST or admin-ajax action.
3. Compare low-privilege and high-privilege responses on object ID and settings endpoints.
4. Check upload MIME and extension handling, and whether generated files are executed.
5. Verify import and serialized-option paths with harmless fixtures and a clean baseline.
6. Report plugin-specific issues with exact version, endpoint, and negative control.

## Verification contract
- Every finding pins plugin or core version and shows the exact capability gap with two identities.
- File or option modification findings require a reversible fixture and post-test restoration.

## False positives
- Public REST read routes intended for unauthenticated content.
- Version banners removed by hardening without an exploitable code difference.
