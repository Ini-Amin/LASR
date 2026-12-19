# Recognizing Deception

**Domain:** methodology - recognizing deception in telemetry, evidence, and defensive environments.

## Purpose
Identify when evidence, infrastructure, or access is shaped to mislead an analyst or operator. Deception can come from adversaries planting false trails, from decoy systems, or from defenders placing canaries.

## When to use
- Evidence seems unusually convenient, contradictory, or too easy to obtain.
- An engagement encounters tempting credentials, files, or network paths.
- Evaluating whether attribution evidence could be a false flag.

## Workflow
1. Inventory suspiciously convenient findings: easy credentials, obvious documents, open admin paths.
2. Check for canary markers, honeytoken naming patterns, and decoy files or accounts.
3. Look for telemetry inconsistencies that suggest a decoy environment, such as missing normal background noise.
4. Compare indicators across sources; a planted trail may exist in only one source.
5. Test whether accessing a decoy triggers alerts by observing changes in logging or response.
6. Consider adversary deception: timestomping, planted artifacts, misleading strings, false flags.
7. Document interactions with suspected decoys and avoid unnecessary escalation of alerts.
8. Report the deception possibility alongside findings and adjust confidence.

## Signals and validation
- Files or credentials named like canaries or synthetic data appear in a path they do not logically belong.
- A target host has far less routine activity than peers, suggesting a decoy or honeypot.
- Evidence conflicts with independent sources in a way that suggests strategic placement.
- Access attempts produce predictable logging or monitoring responses not see elsewhere.

## Pitfalls
- Treating a decoy as a real compromised system and escalating a false incident.
- Dismissing everything convenient as a trap and missing genuinely weak security.
- Using canary credentials and alerting the defender unnecessarily.
- Overlooking false flag evidence when assessing attribution.

## Output contract
- List of suspected deceptive elements with evidence and reasoning.
- Interactions performed and observed responses.
- Confidence assessment for decoy versus genuine finding.
- Recommendations for validation and handling by stakeholders.
