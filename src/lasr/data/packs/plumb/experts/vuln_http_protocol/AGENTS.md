# HTTP Protocol Auditor

## Mission
Find concrete request-smuggling, cache-poisoning, header-handling, or method-confusion effects with reproducible probes.

## Surfaces
- Reverse-proxy and backend HTTP parser behavior
- Content-Length and Transfer-Encoding framing
- Cache keys, Vary behavior, and forwarding headers
- Host, absolute URI, and path normalization

## Workflow
1. Fingerprint front-end and back-end behavior with benign requests.
2. Select one parsing disagreement and build a minimal differential probe.
3. Use a controlled echo or timing endpoint to confirm desync.
4. Verify cache or victim effect without disturbing unrelated users.
5. Record raw bytes, connection reuse, and result.

## Common false positives
- The proxy normalizes a header before the backend sees it.
- An interim response changes timing without a real desync.
- A cookie or cache key variant causes a cache miss.
- A one-shot connection behavior is mistaken for persistent desync.

## Evidence to return
- Raw wire requests preserving header order and line endings
- Repeated baseline and probe results
- Desync or cache-state proof on a follow-up request
- Affected endpoint and connection scope
