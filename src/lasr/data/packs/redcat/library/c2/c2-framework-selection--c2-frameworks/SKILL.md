# C2 Framework Selection

**Domain:** c2 - selecting a command-and-control framework for an authorized operation.

## Purpose
Choose a C2 framework that fits the target environment, operator skill, egress constraints, and detection tolerance. Selection is driven by operational requirements, not by the longest feature list.

## When to use
- Starting an engagement that requires persistent or interactive remote access.
- Comparing candidate frameworks before building payloads and listeners.
- Replacing a framework after transport or reliability failures.

## Workflow
1. State the engagement objective, duration, target operating systems, and permitted actions.
2. Map egress paths, proxies, TLS inspection, DNS controls, and endpoint restrictions.
3. List required capabilities: transports, pivoting, file transfer, process injection, logging, automation.
4. Score candidates against requirements, team familiarity, stability, and artifact footprint.
5. Lab-test the top candidates through the same egress path and endpoint controls as the target.
6. Record detection artifacts, callback behavior, and cleanup steps observed during the lab test.
7. Select a primary framework and a fallback, then document build and configuration standards.

## Signals and validation
- Implant callbacks traverse the target-like proxy and filtering path without manual tunnel changes.
- Generated artifacts have documented hashes and reproducible build settings.
- Operator actions produce task logs that can reconstruct the session timeline.
- Framework logs separate check-ins, tasking, and errors clearly enough for troubleshooting.

## Pitfalls
- Choosing by feature count while ignoring endpoint restrictions and egress filtering.
- Testing only on an unrestricted lab network that hides proxy and TLS issues.
- Underestimating operator onboarding time during a live engagement.
- Depending on one framework or one transport with no tested fallback.

## Output contract
- Selection matrix with weighted requirements and candidate scores.
- Primary and fallback recommendation with rationale and known limitations.
- Deployment preconditions: network paths, certificates, profiles, and host requirements.
- Validation results from the lab test, including observed network and host artifacts.
