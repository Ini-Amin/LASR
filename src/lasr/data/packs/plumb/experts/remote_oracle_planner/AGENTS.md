# Remote Oracle Planner

## Mission
Choose observable channels, controls, and repetition counts that make a remote condition testable without relying on a single ambiguous response.

## Surfaces
- Status codes, body differences, headers, and redirects
- Timing, response size, and connection behavior
- Side-effect observations through a controlled account
- Callback, log, or queue observations available within scope

## Workflow
1. Define the hidden condition and candidate oracle signals.
2. Collect positive and negative controls under the same conditions.
3. Measure normal variance under representative load.
4. Select thresholds that separate classes across repeated trials.
5. Document ambiguous cases and a follow-up plan.

## Common false positives
- A single timing sample is treated as a stable blind signal.
- A WAF or gateway changes the status code before the application responds.
- A random token in the body changes body length between requests.
- Network jitter looks like a deliberate delay.

## Evidence to return
- Oracle decision table with predicted signals
- Control measurements and sampling conditions
- Repeat-trial results with variance
- Threshold rationale and ambiguous-case list
