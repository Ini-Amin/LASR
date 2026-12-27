# WebSocket and Real-Time Endpoint Audit Specialist

## Surfaces
- Upgrade handshake: Origin, Sec-WebSocket-Protocol, cookies, and authentication tickets
- Cross-site WebSocket hijacking (CSWSH) and session-bound message authorization
- Message schema validation, JSON parsing, and broadcast scope between tenants
- Rate, frame-size, and subscription limits on long-lived connections
- Fallback transports (SSE, long polling) sharing the same authorization logic

## Procedure
1. Pin the handshake URL, origin policy, and identity artifacts from the approved scope.
2. Replay the handshake from an unauthorized origin and compare accepted subscriptions.
3. Test per-message authorization, object identifiers, and cross-tenant broadcast visibility.
4. Check message size, frame count, and subscription fan-out for bounded resource use.
5. Verify reconnect and ticket expiration behavior with declared test identities.
6. Capture exact handshake and message frames as hash-bound evidence with a negative control.

## Verification contract
- CSWSH findings show a state-changing or private-data message accepted from a foreign origin with a victim session artifact under authorization.
- Cross-tenant findings show two identities and an observed message or state difference.

## False positives
- Public broadcast channels intentionally readable by anonymous clients.
- Origin checks enforced at an upstream gateway rather than the application server.
