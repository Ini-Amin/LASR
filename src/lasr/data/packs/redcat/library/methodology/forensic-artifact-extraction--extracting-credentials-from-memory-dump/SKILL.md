# Forensic Credential Extraction from Memory

**Domain:** methodology - extracting credentials and secrets from memory images for incident response.

## Purpose
Recover authentication material and keys from memory dumps to support scope assessment and containment. Handle extracted secrets as sensitive evidence and validate before relying on them.

## When to use
- A memory image from a compromised or suspect host is available.
- Responders need to know which credentials or tokens could have been exposed.
- Credential material must be validated to plan resets and containment.

## Workflow
1. Verify the memory image hash and record acquisition method and timestamp.
2. Identify operating system version, build, and architecture before choosing extraction tooling.
3. Locate credential stores appropriate to the platform: logon secrets, vaults, token caches, key material.
4. Run extraction with profile-aware tooling and record tool version and command line.
5. Validate recovered secrets through format checks, cached verifier comparison, or controlled authentication test.
6. Carve supporting context such as process name, address, and session identifiers.
7. Correlate extracted identities with logon events and lateral movement evidence.
8. Redact secrets in reports and store the unredacted copy in the restricted evidence set.

## Signals and validation
- Recovered structures match platform-specific formats and pass parsing without truncated fields.
- Credential material validates against a cached verifier or controlled test without lockout risk.
- Memory region context identifies a plausible owning process and session.
- Extraction runs with the matching profile and completes without major parser errors.

## Pitfalls
- Running extractors with a mismatched profile and accepting garbage output.
- Using live memory rather than the verified acquisition image.
- Printing plaintext secrets into shared logs, tickets, or report bodies.
- Assuming absence of plaintext secrets means credentials were not exposed.

## Output contract
- Image metadata, hash, profile, and extraction tool versions.
- Credential and key inventory with type, owning process context, and confidence.
- Validation notes and lockout or testing precautions taken.
- Redacted report copy and restricted storage location for raw output.
