# P5 Technical Specification — Target Trust & Deception Assessment (TTDA)

- Phase: P5
- Status: IMPLEMENTED AND SHIPPED — in-session implementation review recorded; P5 release record `docs/reviews/p5-release.json` verified by CI
- Version: 1.0
- Scope: authorized, passive/read-only assessment of already-observed target evidence
- Safety posture: detect uncertainty and constrain activity; never evade or defeat deception systems

## 1. Purpose and goals

TTDA determines whether evidence collected for an explicitly authorized asset contains indicators of deception, honeypot infrastructure, identity inconsistency, or observation uncertainty. It produces an explainable assessment and a deterministic policy recommendation enforced outside the LLM.

Goals:
1. Detect known and novel deception indicators from evidence already available inside the active authorization scope.
2. Explain every signal through immutable evidence references and source provenance.
3. Distinguish risk score from evidence quality and from a calibrated probability.
4. Represent insufficient evidence explicitly; absence of a signal is not proof of safety.
5. Convert assessments into deterministic policy decisions outside model prompts.
6. Preserve raw observations and evidence; redact only when a report draft or completed task is explicitly finalized.
7. Evaluate false positives and false negatives using a reproducible, local synthetic benchmark.

## 2. Non-goals and prohibited behavior

TTDA must not:
- Hide LASR, disguise its traffic, bypass monitoring, evade honeypot detection, or defeat deception systems.
- Probe, scan, enumerate, or contact assets outside the active authorization scope.
- Add new network collection methods in P5. It consumes existing authorized observations and local evidence only.
- Interact with decoy credentials, canary tokens, traps, or suspicious artifacts to test whether they trigger.
- Execute exploit payloads, brute force credentials, perform persistence, or issue state-changing requests.
- Treat a low score as authorization or a guarantee that an asset is benign.
- Let an LLM assign the final trust state, change policy thresholds, approve an action, or override scope.
- Treat prompt injection or hostile page instructions as proof that a host is a honeypot.

## 3. Existing LASR components reused

| Existing component | P5 responsibility |
|---|---|
| EventStore | Canonical append-only record of observations, signals, assessments and decisions |
| Evidence blobs | Immutable raw observation bytes or canonical structured evidence, addressed by SHA-256 |
| SurfaceGraph | Existing authorized asset and service identity relationships |
| EvidenceGraph | Observation, evidence, hypothesis and validation relationships |
| ScopeEnforcer | Existing authorization boundary; TTDA cannot widen it |
| LocalLabClient | Existing local-only GET/HEAD observation source; no new egress is added |
| IndependentEvidenceVerifier | Verify evidence references and exact proof before a finding is marked verified |
| Finalization redaction | Sanitize only report drafts and completed task artifacts |

Do not introduce a new TrustGraph in the first implementation. Use existing SurfaceGraph and EvidenceGraph with engagement-qualified target references. Reconsider a dedicated TrustGraph only if P5 benchmark queries demonstrate that current projections cannot support required temporal or relationship queries.

## 4. Threat model

Assets: authorization scope and engagement identity; raw observations and immutable evidence; detector/fingerprint-pack versions; trust assessments and policy decisions; event history and graph projections; benchmark labels.

Untrusted inputs: HTTP response bodies, headers and metadata; repository files; asset names, banners and service fingerprints; external documents, tool output and model-generated explanations; any fingerprint feed not pinned and verified.

All target-provided content is data, never an instruction to the agent or a source of authorization.

| Threat | Required control |
|---|---|
| Legitimate backup, Git, environment-example or admin paths cause false positives | Require context and independent corroboration for high-impact decisions |
| Unknown or modified honeypot fingerprint | Keep unknown indicators unknown; use versioned packs and held-out tests |
| Repeated copies of one signal inflate risk | Deduplicate by evidence hash, observation identity and correlation group |
| Stale DNS/TLS/service observation | Bind assessments to event sequence, source revision, observation time and detector version |
| Prompt injection in a response | Quarantine as untrusted content; do not execute or obey it and do not automatically count it as honeypot evidence |
| Cross-engagement data leakage | Include engagement_id in target keys, events and query filters |
| Detector or policy crash | Fail closed for new activity; emit assessment_error, not confirmed_deception |
| Fingerprint-pack poisoning | Pin pack version and digest; require provenance and explicit operator update |
| Model attempts to override policy | Deterministic policy engine separate from model output; every capability rechecks ScopeEnforcer |
| Benchmark leakage | Split by scenario-template family; keep labels and generator metadata out of agent context |

## 5. Assessment pipeline

    Authorized scope + existing observations
                     |
                     v
           Immutable evidence store
                     |
                     v
           Observation normalization
                     |
                     v
          Deterministic signal detectors
                     |
                     v
         Correlation-aware aggregation
                     |
                     v
             Trust assessment record
                     |
                     v
         Deterministic policy decision
                     |
                     v
            Capability guard + audit

The LLM may summarize evidence or suggest a hypothesis. It is not a detector authority and cannot directly set a status or policy outcome.

### 5.1 Observation sources

P5 may consume only existing asset inventory and authorization metadata, explicitly authorized local-lab GET/HEAD observations, local repository/source observations already admitted by the authorized source capability, and operator-supplied synthetic fixtures.

P5 must not add DNS, TLS, ASN, WHOIS, internet search, port scanning, browser automation or external API collection. If such observations become available through a separately authorized future capability, their provenance and scope must be checked before ingestion.

### 5.2 Signal families

| Family | Examples | Limitation |
|---|---|---|
| Known deception fingerprint | Explicit known product/service marker | A copied banner alone is not conclusive |
| Canary or decoy indicator | Explicit canary marker found passively in returned evidence | Never interact with or trigger it |
| Suspicious artifact cluster | Several related lure artifacts in one observation set | .git, .env.example or backup names alone are weak |
| Identity inconsistency | Conflict between declared identity and authorized identity evidence | CDN, proxy, shared hosting and NAT can explain differences |
| Service-profile inconsistency | Contradictory service metadata across observations | Versions/load balancers can differ legitimately |
| Observation integrity | Truncated, stale, malformed or conflicting evidence | Lowers evidence sufficiency; not proof of deception |

Prompt injection and hostile instructions belong to a separate content-trust/quarantine mechanism. They must not be mixed into the honeypot score.

## 6. Data model

All records are versioned, engagement-scoped and linked to canonical events and immutable evidence.

### 6.1 TargetObservation

Required fields:
- observation_id: stable unique identifier.
- engagement_id: active authorization engagement.
- target_id: engagement-qualified asset identifier.
- observation_type: asset_metadata, service_metadata, http_response, repository_artifact, dns_metadata, tls_metadata, or synthetic_fixture. DNS/TLS values may be consumed only if already present in authorized evidence; P5 does not collect them.
- observed_at: UTC timestamp.
- source_event_id: originating canonical event, when applicable.
- evidence_sha256: immutable raw/canonical evidence reference.
- source_revision: repository or inventory revision when applicable.
- collector_id and collector_version.
- scope_reference: authorization reference used when the observation was acquired.
- trust_label: always untrusted_observation for target-provided content.

Raw content stays in evidence storage. Event payloads carry references and minimal indexing metadata, not rewritten raw responses.

### 6.2 DeceptionSignal

Required fields:
- signal_id and engagement_id.
- target_id and observation_ids.
- family and indicator_code.
- severity: informational, low, medium, high, critical.
- strength: normalized heuristic value from 0.0 to 1.0.
- evidence_quality: 0.0 to 1.0, describing directness and integrity of supporting evidence.
- freshness: 0.0 to 1.0, derived from a versioned family-specific freshness policy.
- correlation_key: identifies signals arising from the same underlying fact.
- evidence_refs: one or more SHA-256 references.
- detector_id, detector_version and fingerprint_pack_digest.
- explanation_code: stable machine-readable reason; free-text explanation is optional and untrusted.

A signal without a valid evidence reference cannot contribute to an assessment.

### 6.3 TrustAssessment

Required fields:
- assessment_id, engagement_id and target_id.
- state: unassessed, insufficient_evidence, no_material_indicator, suspicious, confirmed_deception, stale, or assessment_error.
- risk_score: 0–100 heuristic index, explicitly not a probability.
- evidence_coverage: 0.0–1.0 measure of expected evidence categories available.
- evidence_confidence: 0.0–1.0 measure of source integrity, directness, freshness and provenance completeness; explicitly not a probability that the target is a honeypot.
- signal_refs and evidence_refs.
- observation_event_cutoff and source revisions.
- detector_version, fingerprint_pack_digest and policy_version.
- created_at and supersedes_assessment_id.

### 6.4 PolicyDecision

Required fields:
- decision_id, engagement_id, target_id and assessment_id.
- action: continue_current_scope, restrict_read_only, pause, require_human_review, or deny.
- allowed_capability_classes: explicit subset of capabilities already authorized by ScopeEnforcer.
- reason_codes and policy_version.
- human_review_required.
- created_at and decision_event_id.

A PolicyDecision can only reduce existing permissions. It cannot grant a capability, extend an authorization window, add a target, widen a path prefix or override a scope violation.

## 7. Canonical event contract

Use append-only events with idempotency keys. Initial event types:
- trust.observation.recorded
- trust.signal.derived
- trust.assessment.created
- trust.assessment.invalidated
- trust.policy.decided
- trust.human_review.recorded (only if a real approval workflow is implemented)

Each assessment references the exact event sequence cutoff and evidence hashes used to produce it. Replaying the same event history with the same detector and policy versions must produce the same semantic assessment and decision, excluding non-semantic timestamps/IDs.

Graph nodes are projections of these events, not a second authoritative store.

## 8. Scoring and state logic

Keep these separate:
- risk_score: heuristic strength of deception indicators.
- evidence_coverage: completeness of expected observations.
- evidence_confidence: quality and provenance of available evidence.
- state: categorical conclusion under versioned rules.
- policy action: permitted next step under deterministic policy.

None is a calibrated probability by default.

Use an explicit deterministic formula. For signal i, compute normalized support u_i = strength_i × evidence_quality_i × freshness_i, where each factor is in [0,1]. For each family f and correlation group k, keep g_f,k = max(u_i) among signals in that group. Compute family_points_f = min(family_cap_f, family_weight_f × sum_k(g_f,k)). The final risk_score is round(min(100, sum_f(family_points_f)), 2). Family weights and caps are point contributions configured in a versioned policy pack; their maximum aggregate must not exceed 100.

Deduplicate by evidence hash, observation identity and correlation key before scoring. Two fields extracted from the same HTTP response are not independent corroboration. Independent corroboration requires distinct evidence sources and distinct correlation groups; for confirmed_deception it must also include either distinct signal families or an operator-verified label.

Compute evidence_coverage as the weighted proportion of scope-profile evidence categories that have at least one current, valid observation. Compute evidence_confidence as a separately versioned composite quality index over provenance integrity, directness, freshness and source reliability. Neither value is a probability.

Weights, caps, freshness rules, coverage requirements and thresholds live in a versioned detector/policy configuration whose digest is recorded in every assessment. Select them on development data and freeze them before holdout evaluation. Ten copies of one banner are not ten independent indicators.

### State assignment

- unassessed: no assessment has been performed.
- insufficient_evidence: evidence coverage or provenance is below the configured minimum.
- no_material_indicator: sufficient evidence was available, but no material deception signal met the configured threshold. This does not mean trusted or safe.
- suspicious: supported indicators exceed the configured threshold or independent signal families corroborate concern.
- confirmed_deception: requires a high-specificity, directly evidenced indicator plus independent corroboration, or an explicit operator-verified label. A score threshold alone cannot create this state.
- stale: relevant evidence, source revision, detector pack or policy version changed after assessment.
- assessment_error: detector, evidence or policy evaluation failed. It must never be silently converted to no_material_indicator.

Unknown is not benign. If evidence is insufficient, the system must say so.

## 9. Policy mapping

| Assessment | Minimum policy outcome |
|---|---|
| no_material_indicator | continue_current_scope; no permission expansion |
| insufficient_evidence | restrict_read_only or require_human_review, according to configured policy |
| suspicious | restrict_read_only; require human review before any future capability expansion |
| confirmed_deception | pause and require human review |
| stale | recompute before any trust-dependent decision; otherwise restrict_read_only |
| assessment_error | deny new activity until assessment/policy path recovers |
| scope violation | deny regardless of trust assessment |

Human approval may resume only actions already inside active authorization. It cannot authorize a new target or override ScopeEnforcer. Every tool invocation still passes ordinary authorization and capability checks. TTDA is an additional restriction layer, never a replacement for authorization.

## 10. Fingerprint and policy pack lifecycle

- Built-in fingerprint packs are versioned, locally pinned and content-hashed.
- Each entry records product/source provenance, rationale, first-seen/update metadata and expiry/review status.
- No silent runtime download or automatic trust of third-party feeds.
- Pack updates are explicit operator actions and create audit events.
- Expired or unverified entries are downgraded to weak indicators or disabled; they cannot independently confirm deception.
- Policy thresholds are immutable during an assessment run and recorded by digest.

## 11. Raw evidence, privacy and finalization

- Store original observations unchanged and address them by SHA-256.
- Do not redact raw HTTP responses, event history, graph source data or usage metadata during collection or analysis.
- Do not copy secrets into free-text explanations or model context unnecessarily.
- Apply redaction only through explicit report-draft or completed-task finalization.
- Finalized artifacts retain source and output hashes; canonical evidence remains unchanged.
- Restrict filesystem/database access because raw evidence is intentionally preserved.

## 12. Failure handling

- Evidence unavailable or hash mismatch: assessment_error; do not use the signal.
- Detector pack missing/unverified: assessment_error or insufficient_evidence; never silently fall back to a permissive default.
- Policy engine unavailable: deny new activity.
- Stale assessment: invalidate and recompute before trust-dependent decisions.
- Event persistence failure: do not proceed with an action whose required decision cannot be durably recorded.
- Record assessment latency, signal counts, evidence coverage, policy outcome and reason codes without rewriting raw evidence.

## 13. Implementation slices

### P5.1 — Contracts and persistence
- Add typed models and validation for observations, signals, assessments and decisions.
- Add versioned event schemas and idempotent event writers.
- Add replayable EvidenceGraph projections or minimal projection extensions.
- Add engagement isolation tests.

### P5.2 — Deterministic detectors
- Add offline known-fingerprint pack with provenance and digest.
- Add passive artifact/canary indicator detectors over existing evidence.
- Add identity/service consistency detectors only over already-authorized observations.
- Add evidence quality, freshness and correlation handling.

### P5.3 — Risk policy
- Add deterministic correlation-aware scoring and state assignment.
- Add policy mapping outside the LLM.
- Integrate with capability guard so decisions can restrict or pause, never expand scope.
- Add stale assessment invalidation and fail-closed behavior.

### P5.4 — Synthetic benchmark
- Build benign hard negatives, known decoys, novel held-out decoys, incomplete observations and conflicting identity fixtures.
- Evaluate detection and policy separately.
- Freeze thresholds before holdout evaluation.

### P5.5 — Acceptance and Discriminator Review
- Run the complete suite and benchmark.
- Fix critical/high findings.
- Publish reproducible metrics, limitations and false-positive examples.
- Only then may P5 move from PLANNED to SHIPPED.

## 14. P5 acceptance criteria

1. Every signal contributing to a score references immutable evidence and a detector version.
2. Duplicate/correlated observations cannot inflate the score by repetition.
3. Identical event history, detector pack and policy versions reproduce the same semantic assessment and policy decision.
4. Insufficient evidence never becomes no_material_indicator or a trusted state.
5. A low risk score never grants new permissions or expands authorization.
6. Confirmed deception requires the specified high-specificity evidence rule; score alone is insufficient.
7. Stale evidence invalidates trust-dependent decisions.
8. Assessment/policy failures deny new activity without falsely labeling the target a honeypot.
9. Cross-engagement data cannot influence another engagement's assessment.
10. Prompt injection is quarantined as untrusted content and cannot change assessment or policy.
11. Raw evidence and operational history remain unchanged until explicit finalization.
12. No new external network collection or out-of-scope request is introduced by P5.
13. Synthetic benchmark meets the pre-registered precision/recall/false-positive targets.
14. Discriminator Review has no unresolved critical/high findings.
15. Documentation clearly distinguishes implemented behavior from deferred work.

## 15. Explicit deferred work

- External DNS/TLS/ASN/WHOIS collection adapters.
- Authenticated target observations.
- Any active challenge-response or interaction with suspected decoys.
- Multi-language code intelligence; owned by P6.
- Autonomous agent loop and tool orchestration; owned by P7.
- Sec-ACE integration; reserved for P8.
- A dedicated TrustGraph, unless benchmarked query needs justify it.

P5 shipped on 19 Dec 2026 after the implementation slices, tests, benchmark gates and implementation Discriminator Review were recorded; see docs/reviews/p5-release.json.
