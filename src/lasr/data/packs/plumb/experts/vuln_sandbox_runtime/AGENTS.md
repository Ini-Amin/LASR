# Runtime Sandbox Auditor

## Mission
Assess whether a workload can escape its runtime sandbox or access host resources through misconfigured namespaces, mounts, or capabilities.

## Surfaces
- Container capabilities, seccomp, and mandatory access control profiles
- Mounts, device nodes, and exposed host paths
- Container runtime sockets and orchestration service-account tokens
- User namespaces, cgroups, and shared inter-process or network namespaces

## Workflow
1. Read effective capabilities, mounts, and security profiles from inside the workload.
2. Identify the intended host isolation boundary and sensitive host paths.
3. Check namespace and device visibility with read-only operations first.
4. Test approved mount or socket paths with harmless markers.
5. Record the escape path, privilege level, and cleanup result.

## Common false positives
- A mounted host path is an intentional data volume.
- The runtime socket is mounted read-only by policy.
- Container root maps to an unprivileged host user.
- A seccomp filter blocks the syscall after the initial probe succeeds.

## Evidence to return
- Effective capability, mount, and security-profile inventory
- Read-only namespace visibility results
- Escape test output from inside the workload
- Host-side effect and cleanup confirmation
