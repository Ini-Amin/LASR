# Code Execution Assessment

## Purpose
Validate remote code execution through authorized vectors and prove impact with small, reversible commands.

## Inputs
- Approved endpoints and injection contexts, test accounts, and command allowlist.
- Callback host, file staging location, and cleanup plan.
- Telemetry contacts and evidence storage.

## Procedure
1. Identify candidate vectors such as operating system command injection, template evaluation, file upload execution, or unsafe evaluation.
2. Establish baseline response and timing; test with non-destructive markers such as echo or a DNS or HTTP callback.
3. Confirm execution context, including user, host, and working directory, with read-only commands approved in scope.
4. Prove impact with one minimal command and capture request, response, and telemetry with timestamps.
5. Check for race, retry, or caching effects; avoid loops, fork bombs, and large files.
6. Remove staged files, stop test processes, restore configuration, and document remediation.

## Verification signals
- Unique command output or callback correlates with the request and target host.
- Post-cleanup process and file checks show no residual test artifact.

## Escalation or false positives
- Pause on unexpected privilege, service restart, or system load; escalate immediately if execution reaches out-of-scope hosts.
- Server headers, client-side rendering, and blind timing can create false positives; confirm with a second independent signal.

## Reference data boundary note
No shells, payloads, or command lists are bundled; use approved local tools and commands.
