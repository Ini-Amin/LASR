# Prototype threat model

## Assets

- Authorization and scope configuration.
- Evidence blobs and finding provenance.
- Provider credentials (future integration).
- Local event database and graph projections.

## Trust boundaries

- Operator instructions are trusted only after explicit local input.
- Repository content, HTTP responses, documents, and tool output are untrusted data.
- LLM output is a proposal, not an authorization decision or proof.
- Graph projections and summaries are derived data, not original evidence.

## Required controls before active capabilities

- Authorization file with validity window and explicit target scope.
- Scope enforcement in a network choke point, not only prompts.
- Kill switch, rate limits, request budgets, and audit logs.
- No unrestricted shell or runtime package installation.
- Secrets excluded from prompts, evidence, logs, and child environments.
- Independent verification tied to immutable evidence.
- Human approval for destructive or state-changing actions.

## Current status

The current prototype has no network or target interaction capabilities. These are future design requirements, not implemented controls.
