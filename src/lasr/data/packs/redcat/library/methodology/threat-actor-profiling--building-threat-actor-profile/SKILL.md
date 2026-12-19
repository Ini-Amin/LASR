# Threat Actor Profiling

**Domain:** methodology - building structured, evidence-based threat actor profiles.

## Purpose
Create profiles that describe an actor's targeting, capabilities, infrastructure, and behavior while separating evidence from inference. Profiles are living documents that support detection and prioritization.

## When to use
- An analyst must consolidate reporting about an actor into one reference.
- Planning defenses or hunts against a likely adversary.
- Comparing actors or resolving naming differences across reports.

## Workflow
1. Define the purpose and the actor boundary for the profile.
2. Collect reporting and record source, date, and reliability.
3. Extract confirmed facts: targeting, tools, infrastructure, procedures, and timeline.
4. Record aliases and naming relationships without forcing one naming scheme on all sources.
5. Map procedures to a standard technique taxonomy for consistency.
6. Label inferences and estimates separately from observed evidence; assign confidence.
7. Identify intelligence gaps and collection needs.
8. Set a review cadence and version history for updates.

## Signals and validation
- Facts cite specific reports or evidence, and confidence matches source quality.
- Behavioral patterns remain consistent across independent reporting or discrepancies are noted.
- Infrastructure or tool overlap with other actors is evaluated rather than assumed unique.
- Consumers can use the profile to prioritize detections or hunts.

## Pitfalls
- Blending multiple actors under one name because of similar tooling.
- Copying vendor narrative instead of synthesizing evidence and noting disagreement.
- Treating a static profile as current without review dates.
- Overstating attribution confidence from a single indicator or naming claim.

## Output contract
- Profile summary: aliases, active period, targeting, and confidence.
- Evidence-backed behavior and tooling matrix.
- Infrastructure notes and relationships to other actors or campaigns.
- Intelligence gaps, confidence scale reference, sources, and review date.
