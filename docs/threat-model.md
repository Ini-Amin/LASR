# LASR threat model

## Assets

- Authorization and scope configuration.
- Event history, graph projections, snapshots and evidence blobs.
- Provider usage metadata and budget reservations.
- Local run manifests and observability logs.

## Trust boundaries

- Operator-supplied authorization scope is the source of capability limits.
- Repository content, HTTP responses, documents and tool output are untrusted data.
- LLM output is a proposal, not an authorization decision or proof.
- Graph projections, context digests and reports are derived data, not original evidence.

## Implemented controls

- Time-bounded authorization context with explicit reference and authorized-by fields.
- Repository paths must resolve under approved roots.
- Local HTTP requests require an exact approved origin using a literal loopback IP.
- Only GET and HEAD are accepted; redirects are not followed.
- A local kill switch, request budget, rate governor and audit events guard the sole lab gateway.
- Evidence verification recomputes SHA-256 and checks exact quotes from stored evidence.
- Secrets under sensitive metadata keys are redacted from structured logs and manifests.

## Deployment requirements

The local gateway is an application-level control, not an OS firewall. Run LASR in a dedicated unprivileged environment with outbound networking disabled except for the intended local lab path. Do not expose the control interface to the network. Do not place credentials in free-text logs or evidence metadata.
