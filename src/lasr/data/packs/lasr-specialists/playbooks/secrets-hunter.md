# Exposed Secrets and Credential Material Hunt

## Surfaces
- Operator-approved repositories, history, tags, CI logs, and build artifacts
- Client bundles, source maps, configuration files, and environment templates
- Public storage objects and documentation within the authorized scope

## Procedure
1. Fix the approved root, commit range, and time window before scanning.
2. Run pattern and entropy checks with secret-family redaction enabled at ingestion.
3. Classify hits by key type, active versus rotated state, and reachable privilege.
4. Revoke or rotate confirmed live credentials through the operator, never through the model.
5. Record file path, commit or URL, and redacted fingerprint; never store raw secret values in findings.

## Verification contract
- A confirmed secret finding includes a redacted snippet, its source location, and a validity check performed only with operator approval.
- EventStore and report finalizers must redact the raw value before sharing.

## False positives
- Placeholder tokens, test fixtures, documentation examples, and public keys.
- Hashes or identifiers that resemble keys but have no verification endpoint.
