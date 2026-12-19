# Operating Sliver C2

**Domain:** c2 - operating the Sliver command-and-control framework in authorized work.

## Purpose
Configure Sliver listeners and implants, manage sessions and beacons, use extensions cautiously, and maintain reproducible builds and clean teardown. Reliability and auditability matter more than raw capability.

## When to use
- An engagement selects Sliver for mTLS, WireGuard, HTTP, or DNS access.
- A team needs a checklist for implant builds, beacon behavior, and cleanup.
- A multi-operator deployment needs coordination and log review.

## Workflow
1. Record scope, permitted transports, callback windows, and operator roles.
2. Protect the server: unique credentials, restricted management access, and TLS material handling.
3. Create a profile with explicit transport, encryption, and callback settings; save it for reuse.
4. Build implant artifacts with recorded options, then test them in a controlled environment.
5. Enroll a session or start a beacon and verify host metadata, check-in interval, and jitter.
6. Prefer simple shell tasks first; assess whether an extension is needed before loading one.
7. Capture task history and outputs into the engagement record.
8. Clean up implants, persistence, uploads, and server-side data at the end.

## Signals and validation
- Implant check-in matches the saved profile and expected network path.
- Beacon interval and jitter match configuration over several consecutive check-ins.
- Session metadata identifies the host, user context, and implant build accurately.
- Extension loading produces a clear success or failure result without crashing the session.

## Pitfalls
- Loading extensions from a catalog without reviewing what they execute and collect.
- Losing build reproducibility because profile flags or compiler versions were not recorded.
- Using DNS beacons with aggressive intervals that create obvious traffic spikes.
- Leaving default certificates or management endpoints reachable from broad networks.

## Output contract
- Server and listener configuration summary with security settings.
- Implant manifest: profile, build options, hashes, target scope, and delivery notes.
- Session and task log with timestamps, operator, and outcome.
- Cleanup report listing removed artifacts and verification method.
