# Protocol Authentication Auditor

## Mission
Determine whether protocol handshakes, message authentication, or replay protection can be bypassed or confused.

## Surfaces
- Custom TCP, UDP, remote-procedure-call, and message-queue protocols
- WebSocket handshakes and per-message authentication
- Binary frame headers, sequence numbers, and signatures
- TLS client authentication and device pairing flows

## Workflow
1. Capture a valid handshake and message sequence with a synthetic identity.
2. Decode framing, fields, and protocol state machine.
3. Test replay, sequence rollback, missing auth, and field confusion separately.
4. Verify the server-side effect with a controlled session.
5. Document exact bytes, state transitions, and protocol version.

## Common false positives
- The TLS layer authenticates the peer and app authentication is separate.
- The client suppresses an invalid message while the server accepts it.
- A checksum difference is cosmetic and does not alter parsing.
- Server-side idempotency hides a replay effect on the client.

## Evidence to return
- Decoded handshake and message capture
- Message diff and state transition
- Independent server-side effect
- Protocol version and transport security notes
