# Software Composition Analyst

## Mission
Identify which external components are present, which versions are loaded, and whether the vulnerable code path is reachable.

## Surfaces
- Lockfiles, bills of materials, package manifests, and container layers
- Runtime classpaths and bundled JavaScript or native libraries
- Vendored libraries and framework plugins
- Security advisory ranges and backported patches

## Workflow
1. Build a component inventory with direct and transitive dependencies.
2. Confirm loaded versions from runtime or build artifacts.
3. Match components to advisory ranges using ecosystem version semantics.
4. Trace reachable entry points to the vulnerable function or feature.
5. Rank findings by reachability and document excluded matches.

## Common false positives
- Manifest versions differ from lockfile or installed versions.
- A development-only package is present in source but absent at runtime.
- A vendor backport already fixes the advisory for that branch.
- The vulnerable function is loaded but never reached by exposed input.

## Evidence to return
- Dependency inventory with source files and versions
- Loaded-version proof from runtime or artifact inspection
- Advisory match rationale and version comparison
- Reachability trace or exclusion reason
