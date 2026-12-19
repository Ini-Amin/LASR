# Cross-Site Scripting Assessment

## Purpose
Validate reflected, stored, and DOM-based cross-site scripting with controlled payloads, clear execution evidence, and minimal user impact.

## Inputs
- Approved application URLs, test accounts, browser and proxy setup, and allowed callback host.
- Input reflection points, encoding contexts, and content security policy observations.
- Evidence storage and test data cleanup rules.

## Procedure
1. Map inputs, outputs, and rendering contexts in HTML, attributes, URLs, scripts, and styles; record baseline.
2. Send benign markers first; confirm reflection or storage and inspect the exact encoding.
3. Test context-appropriate payloads with a harmless callback or document object model marker; avoid credential theft.
4. For stored scripting, use an isolated test record and a second viewer session under approved roles.
5. Inspect content security policy, cookies, and sanitizer behavior; record whether execution succeeds or is mitigated.
6. Delete test content, save screenshots and browser or network evidence, and recommend output encoding and policy fixes.

## Verification signals
- Callback or document object model marker fires in the intended origin and only for the test user.
- Raw response, document snapshot, and execution log align on timestamp and payload.

## Escalation or false positives
- Escalate scripting that affects administrator sessions or broadly viewed pages; coordinate to avoid real-user exposure.
- Self-scripting, browser extensions, cached content, and sanitized markers can create false positives; reproduce in a clean browser profile with network capture.

## Reference data boundary note
No payload libraries, browser extensions, or callback tooling are bundled; use approved local assets.
