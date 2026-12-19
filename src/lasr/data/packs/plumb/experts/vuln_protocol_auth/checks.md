# Protocol Authentication Auditor Verification Checklist

- [ ] Protocol framing and handshake fields are documented.
- [ ] A valid synthetic session is captured as baseline.
- [ ] Replay tests use both fresh and reused connections.
- [ ] Sequence, nonce, and timestamp checks are tested individually.
- [ ] Missing or altered auth fields are sent directly.
- [ ] Server-side effect is confirmed independently.
- [ ] Transport protections are not mistaken for application auth.
- [ ] Exact bytes and state transitions are saved.
