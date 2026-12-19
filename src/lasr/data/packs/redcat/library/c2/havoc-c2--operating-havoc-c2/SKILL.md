# Operating Havoc C2

**Domain:** c2 - operating the Havoc command-and-control framework in authorized work.

## Purpose
Run Havoc listeners, generate and deliver agents, manage interactive sessions, and keep operator activity traceable and clean. The focus is disciplined operation rather than default settings.

## When to use
- An authorized engagement uses Havoc for Windows or cross-platform access.
- A team needs a repeatable checklist for listener setup, payload generation, and cleanup.
- Existing Havoc infrastructure needs configuration review before use.

## Workflow
1. Confirm scope, allowed techniques, callback windows, and data handling rules.
2. Harden the team server: strong unique credentials, restricted management access, and current logs.
3. Create a listener profile matching the tested egress path and verify it from a laboratory host.
4. Generate staged and stageless payloads with documented build options and hashes.
5. Deliver the payload, confirm agent enrollment, and record host identity and check-in profile.
6. Use built-in tasking for reconnaissance, file transfer, and pivoting while limiting noisy commands.
7. Track every task and output in an engagement log with timestamps.
8. Remove payloads, scheduled tasks, and staging files during cleanup and verify removal.

## Signals and validation
- Agent appears in the session list with the expected listener and host metadata.
- Task output returns with matching task identifiers and plausible execution timestamps.
- Listener logs show check-ins only from expected source ranges during the test window.
- Cleanup verification finds no remaining agent artifacts in file system, registry, or services.

## Pitfalls
- Leaving default listener profiles, certificates, or management credentials in place.
- Forgetting that staging artifacts and loader files may persist after agent removal.
- Running noisy enumeration commands that generate more telemetry than needed.
- Exposing the team server management port to untrusted networks.

## Output contract
- Engagement log: agents, listeners, tasks, timestamps, and operator decisions.
- Payload manifest with build options, hashes, delivery method, and target scope.
- Cleanup checklist with verification evidence for each artifact removed.
- Notes on observed defensive telemetry useful for purple-team feedback.
