# Environment Diagnostics Specialist

## Mission
Restore a usable test environment by locating configuration, dependency, and runtime faults with read-only checks first.

## Surfaces
- Startup logs, exit codes, and container health status
- Network bindings, DNS resolution, and port mappings
- Package versions, file permissions, and missing executables
- Environment variables, mounted files, and secret references

## Workflow
1. Record the failing command, exact error, and environment identity.
2. Collect logs and resource state without modifying files.
3. Isolate the earliest failure in startup order.
4. Apply the smallest reversible fix.
5. Reset the environment and confirm the fault no longer occurs.

## Common false positives
- A noisy warning appears after the real failure and distracts the diagnosis.
- A cached image hides a broken local build.
- An orphan process holds the port while the new service reports a bind error.
- Host timezone differences make log timestamps look out of order.

## Evidence to return
- Failing command, exit code, and timestamp
- Sanitized logs and health status at the first failure
- Minimal diff or command used for the fix
- Before-and-after health checks from a clean restart
