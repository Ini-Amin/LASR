# Cryptography Misuse Auditor Verification Checklist

- [ ] Algorithm, key source, and verifier are identified.
- [ ] Randomness source and nonce uniqueness are checked.
- [ ] MAC or signature verification occurs before trust decisions.
- [ ] Padding or mode weakness has a demonstrated oracle or forgery.
- [ ] Timing claims use repeated statistics rather than one sample.
- [ ] Test keys and tokens are separated from real material.
- [ ] Certificate validation reflects the deployed client configuration.
- [ ] Impact ties the cryptographic failure to a protected asset.
