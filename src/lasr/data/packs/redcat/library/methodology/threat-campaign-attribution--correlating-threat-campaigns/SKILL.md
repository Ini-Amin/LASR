# Threat Campaign Correlation and Attribution

**Domain:** methodology - correlating activity into campaigns and assessing attribution.

## Purpose
Cluster related activity and evaluate who or what is responsible using evidence and explicit alternatives. Attribution is probabilistic and must distinguish tactical overlap from shared identity.

## When to use
- Multiple incidents, indicators, or reports may be related.
- A team needs to assess whether activity belongs to a known actor or campaign.
- Reviewing an attribution claim for evidence and confidence.

## Workflow
1. Define the activity set, time range, and the attribution question being asked.
2. Normalize indicators and events so clustering operates on consistent entity types.
3. Test relationships across infrastructure, code, procedures, timing, victimology, and tooling.
4. Distinguish tactical similarity from shared infrastructure or code-level overlap.
5. Build alternative hypotheses, including shared tooling by unrelated actors and false flags.
6. Evaluate evidence against each hypothesis and record contradicting data.
7. Assign operational attribution if the question is what to do next, or strategic attribution if the question is who.
8. State confidence and supporting evidence, then define what would change the assessment.

## Signals and validation
- Shared infrastructure or code artifacts are unique or rare enough to support linkage.
- Timing and victimology align with a coherent operational pattern.
- Independent sources support the relationship without all deriving from one original claim.
- Alternative explanations are tested and documented, not merely mentioned.

## Pitfalls
- Clustering by a single indicator such as a hosting provider or user agent.
- Ignoring false flag possibilities and reused tooling from public leaks.
- Overstating confidence because two reports repeat the same underlying source.
- Treating tactical overlap as proof of same actor.

## Output contract
- Campaign cluster definition with included and excluded activity.
- Evidence matrix mapping relationship types to supporting evidence.
- Alternative hypotheses considered and reasons for rejection or retention.
- Attribution statement with confidence, scope, and indicators that would revise it.
