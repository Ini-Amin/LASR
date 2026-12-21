# LASR threat model

## Assets

- Authorization and scope configuration.
- Event history, graph projections, snapshots and evidence blobs.
- Provider usage metadata and budget reservations.
- Local run manifests and observability logs.
- Finalized report and task artifacts.

## Trust boundaries

- Operator-supplied authorization scope is the source of capability limits.
- Repository content, HTTP responses, documents and tool output are untrusted data.
- LLM output is a proposal, not an authorization decision or proof.
- Graph projections, context digests and reports are derived data, not original evidence.
- Finalization redaction is a presentation boundary over already-stored canonical evidence; it does not change canonical evidence, which has already had operator secret-environment values redacted at ingestion.

## Implemented controls (P0–P4)

- Time-bounded authorization context with explicit reference and authorized-by fields.
- Repository paths must resolve under approved roots.
- Local HTTP requests require an exact approved origin using a literal loopback IP and an explicit path prefix.
- Only GET and HEAD are accepted; redirects are not followed.
- A local kill switch, request budget, rate governor and audit events guard the sole lab gateway.
- Evidence verification recomputes SHA-256 and checks exact quotes from stored evidence.
- Final report/task redaction operates on a copy and records source/output hashes.
- Run manifests reject credential-named configuration fields rather than silently rewriting them.

## Hunt runtime controls

- Explicit host allowlist scope plus operator-approved discovered hosts; every tool call, including shell and codemode inner calls, passes one execution gate.
- Operator identification header is always sent and cannot be removed or spoofed by model or script.
- Target content is untrusted data, framed with a fresh nonce per result; confirmed findings require hash-bound evidence and a verbatim quote.
- Never-list patterns, POSIX sandbox limits, and a loopback traffic-recording proxy are defense in depth, not OS isolation or a sandbox.
- Secrets are redacted from events, evidence, spills, reports, benchmark records and bundles; provider config files use mode 600 in mode 700 directories.
- Resumable sessions reconstruct state from the append-only event log; in-flight tool calls are not replayed.
- The safety lab is a loopback practice target, not a vulnerability benchmark or a security boundary.

## Redaction and data handling

Operator secret values from secret-named environment variables are redacted at ingestion by EventStore.append() and EventStore.put_evidence() before payloads are hashed or stored. Other raw event history, response evidence, usage metadata and operational telemetry are preserved without general redaction during collection or analysis. Apply finalize_report_draft() or finalize_completed_task() before sharing a report or completed task artifact.

Because non-secret raw telemetry is preserved, keep the event database and logs access-controlled. Do not place live credentials in free-text metadata or operational logs; environment-based redaction is a safety net, not permission to log secrets.

By default event payloads are stored as plaintext JSON in the SQLite `events.payload_json` column. That includes raw headers, cookies, URLs, notes, and findings after ingestion-time secret-family redaction. Evidence blobs and event payloads share an opt-in authenticated encryption path: setting `LASR_EVIDENCE_KEY` (or passing `evidence_key` to `EventStore`) encrypts new blobs and new event payloads with explicit `encrypted` / `payload_encrypted` markers; reads decrypt them transparently while legacy plaintext rows stay readable. Without a key, protect the database file with filesystem permissions and disk encryption; do not assume the event ledger is encrypted at rest.

## Operator protection increment

Local evidence previews verify the complete SHA-256 digest and escape nonliteral bytes without opening or executing content. Explicit report export writes only finalized JSON to a private POSIX directory and refuses overwrite. These controls do not identify honeypots or provide a malware scanner. Reports still require human review before sharing.

## Planned P5 — Target Trust & Deception Assessment (deterministic slice shipped, full phase not implemented)

P5 design is documented in docs/ttda/spec.md and reviewed in docs/reviews/p5-ttda-design-discriminator-review.md. A deterministic counterdeception slice shipped 16 Dec 2026 and pre-execution shell command assessment was activated 18 Dec 2026 (see docs/ttda/counterdeception-slice.md). The following are design requirements for the full phase, not all currently implemented controls:

- Assess only observations already collected under an explicit authorization scope.
- Keep risk score, evidence coverage, evidence confidence, trust state and policy action separate.
- Preserve raw observations and immutable evidence apart from ingestion-time redaction of operator secret environment values; apply broader redaction only at explicit report/task finalization.
- Treat target content as untrusted data. Prompt injection is a separate content-quarantine concern, not automatic honeypot proof.
- Enforce restrictive policy outside the LLM; TTDA may pause or reduce capabilities but never expand authorization.
- Represent insufficient evidence, stale evidence and assessment errors explicitly.
- Use versioned fingerprint packs and held-out local synthetic fixtures.

## Deployment requirements

The local gateway is an application-level control, not an OS firewall. Run LASR in a dedicated unprivileged environment with outbound networking disabled except for the intended local lab path. Do not expose the control interface to the network.
