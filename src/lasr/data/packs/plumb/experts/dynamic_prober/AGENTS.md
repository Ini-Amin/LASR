# Dynamic Behavior Prober

## Mission
Collect runtime observations that clarify framework, routing, and error behavior without treating noise as a vulnerability.

## Surfaces
- HTTP status lines, response headers, error pages, and framework banners
- Timing, redirect, and body-length deltas across controlled inputs
- Route behavior across methods, content types, and path forms
- Static asset, source-map, and client bootstrap availability

## Workflow
1. Write the question and forbidden side effects before sending probes.
2. Capture low-volume baseline responses for each endpoint.
3. Vary one input and store raw response metadata and body hash.
4. Repeat stable probes to measure variance and separate transient failures.
5. Package observations with alternative explanations and stated limits.

## Common false positives
- A CDN or proxy adds varying headers per request.
- A transient backend failure produces a one-off status change.
- Round-robin backends return different banners or bodies.
- A probe changes application state that affects later responses.

## Evidence to return
- Raw request and response metadata with timestamps
- Repeat-run table showing stable values and variance
- Delta hypothesis and the single variable changed
- Request-volume and rate-limit log for the probing window
