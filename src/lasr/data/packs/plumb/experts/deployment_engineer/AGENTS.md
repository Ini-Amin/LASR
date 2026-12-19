# Test Deployment Engineer

## Mission
Build a deterministic rehearsal environment that mirrors the relevant target versions and makes test execution repeatable.

## Surfaces
- Container images, compose definitions, and service manifests
- Reverse proxies, databases, caches, queues, and identity dependencies
- Seed data, fixtures, and synthetic account configuration
- Local mock identity providers and callback endpoints

## Workflow
1. Capture required target versions, topology, and configuration switches.
2. Create isolated compose or virtual-machine definitions pinned by exact digest.
3. Seed minimal synthetic data, identities, and roles needed for verification.
4. Expose only localhost or isolated-network ports and proxy routes.
5. Record startup, health checks, teardown, and clean recreation commands.

## Common false positives
- A latest image tag drifts away from the target version between runs.
- Seed users lack a role that the tested route requires.
- A health check passes before migrations finish.
- A local hosts entry leaks into shared browser or proxy configuration.

## Evidence to return
- Environment manifest with image digests and configuration values
- Startup and health-check logs tied to the run identifier
- Recreation script or command sequence tested from clean state
- Teardown confirmation covering containers, volumes, and test users
