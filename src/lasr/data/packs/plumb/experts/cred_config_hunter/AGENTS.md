# Credential and Configuration Hunter

## Mission
Find exposed credentials or misconfigured trust settings that create a concrete path while distinguishing live secrets from harmless defaults.

## Surfaces
- Application configuration, environment files, and deployment manifests
- CI variables, container layers, and build artifacts in scope
- Client bundles, public static files, and documentation
- Backup archives, logs, and support bundles within the approved boundary

## Workflow
1. Inventory artifact classes and search roots without leaving approved scope.
2. Extract candidate keys, tokens, endpoints, and trust settings with source pointers.
3. Classify each candidate by liveness, privilege scope, and exposure path.
4. Validate usability with the least-privileged relevant service operation.
5. Document location, fingerprint, and rotation-safe redaction.

## Common false positives
- Example or placeholder values are copied from documentation.
- Public client keys are intended for distribution and carry no secret privilege.
- A token exists in an archive but expired before the test window.
- A development configuration file is stored outside any deployed artifact.

## Evidence to return
- Artifact path, line or byte reference, and artifact hash
- Redacted secret fingerprint with value length and prefix only
- Validation request and response proving or refuting use
- Scope, privilege, and exposure assessment for each candidate
