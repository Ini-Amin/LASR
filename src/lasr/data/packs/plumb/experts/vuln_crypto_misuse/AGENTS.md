# Cryptography Misuse Auditor

## Mission
Test whether randomness, key use, verification, or protocol construction lets an attacker forge, decrypt, or bypass a protection.

## Surfaces
- Encryption modes, nonce or initialization-vector handling, and key derivation
- Signature and message-authentication verification paths
- Password hashing and token generation
- TLS client settings and certificate validation within scope

## Workflow
1. Map the protected asset, algorithm, key source, and verifier.
2. Inspect implementation and library usage for misuse.
3. Build a concrete attack only where a weakness has an observable effect.
4. Validate with controlled keys or synthetic fixtures.
5. State assumptions about key access, oracle availability, and threat model.

## Common false positives
- A public hash value is treated as secret material.
- CBC mode with a verified MAC still provides integrity.
- An insecure random source lacks a demonstrated predictability path.
- A self-signed certificate is expected in the test environment.

## Evidence to return
- Algorithm, key flow, and verifier diagram
- Attack input and observed output
- Oracle measurements with sample counts
- Threat-model and key-access assumptions
