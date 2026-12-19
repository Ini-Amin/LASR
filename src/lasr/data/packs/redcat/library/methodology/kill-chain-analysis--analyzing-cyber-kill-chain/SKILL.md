# Cyber Kill Chain Analysis

**Domain:** methodology - mapping adversary activity to kill chain phases and defensive opportunities.

## Purpose
Use the kill chain to organize evidence into phases, identify where activity was observed or missed, and choose controls that interrupt the intrusion. It is a communication and gap-finding model, not a mandatory sequence.

## When to use
- An incident review needs a clear phase-by-phase narrative for technical and management audiences.
- A team wants to identify detection gaps along an intrusion path.
- Planning tabletop exercises or control coverage reviews.

## Workflow
1. Define the intrusion window and evidence sources included.
2. List confirmed adversary actions with timestamps and evidence references.
3. Map each action to the most specific kill chain phase it represents.
4. Mark phases with no observed activity as either unobserved or possibly not executed.
5. Identify telemetry that should have covered each phase and note collection gaps.
6. For each phase, list defensive opportunities that could detect or interrupt the action.
7. Assess whether observed evidence supports phase transitions and where response could have intervened earlier.
8. Summarize findings and prioritized control improvements.

## Signals and validation
- Each mapped action cites evidence and a timestamp from a reliable source.
- Missing phases have an explicit explanation referencing telemetry coverage or scope limits.
- Action order is temporally plausible even when the adversary operated in parallel.
- Defensive opportunities map to concrete sensor, policy, or process changes.

## Pitfalls
- Forcing every phase to be populated even when evidence does not support it.
- Treating the kill chain as identical to ATT&CK; the kill chain is coarser and linear.
- Hindsight bias that assumes defenders should have noticed every step at the time.
- Ignoring failed attempts and activity that was blocked before a phase completed.

## Output contract
- Phase-by-phase table with evidence references, timestamps, and confidence.
- Coverage gap list distinguishing missing telemetry from no observed activity.
- Ranked defensive opportunities with expected effect on each phase.
- Concise narrative suitable for incident review and exercise debrief.
