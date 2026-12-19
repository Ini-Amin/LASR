# Indicator of Compromise Analysis

**Domain:** methodology - assessing indicators of compromise for validity and detection value.

## Purpose
Turn raw indicators into context-rich, confidence-rated observables that support detection and investigation. An indicator without context or lifespan is a guess.

## When to use
- A report, feed, or alert supplies hashes, domains, addresses, or URLs to evaluate.
- Detection rules need indicators with false-positive and expiration guidance.
- An investigation needs to decide whether an indicator is worth blocking or hunting.

## Workflow
1. Record the indicator source, collection date, and original formatting; refang only after preservation.
2. Classify indicator type and normalize formatting without losing the original value.
3. Gather context: DNS, registration, certificate, ASN, hosting type, file metadata, first-seen.
4. Check temporal relevance and expiration against the incident or campaign window.
5. Search internal telemetry for prior appearances and known-good matches.
6. Validate file hashes by obtaining or verifying the sample where possible.
7. Assign confidence and operational action: block, hunt, monitor, or enrich further.
8. Package the indicator set with context, TTL, and detection suggestions.

## Signals and validation
- Independent evidence supports the indicator, such as infrastructure overlap or sample analysis.
- Appearance in internal telemetry is plausible and not explained by a common CDN or shared host.
- Hash verification matches a real file and the file behavior fits the claim.
- Confidence rises when multiple distinct indicators from the same incident support each other.

## Pitfalls
- Treating a shared hosting address or popular CDN domain as uniquely malicious.
- Trusting reputation feeds without checking first-seen dates and current ownership.
- Ignoring TTL guidance and leaving expired indicators in blocklists forever.
- Forgetting to defang or safely handle indicators that arrive defanged or embedded in markup.

## Output contract
- Indicator table: original value, normalized value, type, context, confidence, and TTL.
- Evidence references for enrichment and validation steps.
- Action recommendation per indicator with expected false-positive sources.
- Notes on indicators that require sample retrieval or further analysis.
