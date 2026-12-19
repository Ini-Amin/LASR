# Unauthenticated Identity Harvester Verification Checklist

- [ ] Anonymous baseline uses a fresh cookie jar and no auth header.
- [ ] Public flows are tested for leakage and state creation.
- [ ] Each identifier is classified public, opaque, or sensitive.
- [ ] Object linkage is demonstrated rather than guessed.
- [ ] Cached or personalized responses are excluded.
- [ ] Invite, preview, and reset tokens have scope and expiry checked.
- [ ] Replay from a clean anonymous session reproduces the result.
- [ ] Privacy-sensitive values are redacted in output.
