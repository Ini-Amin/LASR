# Supply Chain Security Assessment

## Purpose
Assess authorized dependency, build, registry, and continuous integration paths for tampering, credential exposure, and provenance gaps.

## Inputs
- Approved repositories, package managers, build configurations, and artifact stores.
- Dependency manifests, lockfiles, software bills of materials, and build logs.
- Read-only registry credentials and evidence storage.

## Procedure
1. Map source repositories, build runners, secret stores, artifact registries, and deployment trust paths.
2. Inspect dependency pinning, lockfile integrity, package sources, install scripts, and maintainer signals.
3. Review build workflows for untrusted input, pull-request secrets, token permissions, and artifact signing.
4. Test typosquatting or dependency confusion exposure using an approved private namespace and harmless package.
5. Verify artifact provenance, checksums, and promotion controls from build to deploy.
6. Document exposure and recommend pinning, least-privilege tokens, signed artifacts, and isolated builds.

## Verification signals
- Suspected tampering path is supported by manifest, build log, or registry metadata.
- Test package does not reach production and is removed from registry and cache.

## Escalation or false positives
- Escalate if a real secret is exposed, a malicious package is installed, or a production artifact is affected.
- Mirror metadata, internal re-packaging, and stale bills of materials can create false positives; confirm checksum and registry origin.

## Reference data boundary note
No package lists, software bills of materials, or registry credentials are bundled; use approved local exports.
