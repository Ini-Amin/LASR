# P3 Discriminator Review — Runtime Reliability

- Phase: P3
- Review type: adversarial in-session review, followed by automated regression tests
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Date: 2026-12-15

## Review questions

1. Can retrying an event create duplicate state?
2. Can an idempotency key be reused with different content?
3. Does hash verification remain compatible with pre-idempotency events?
4. Can a snapshot be changed without detection?
5. Does restoring a graph replay all later events?
6. Can snapshot restore overwrite nodes from another graph?
7. Can concurrent reservations overspend a configured budget?
8. Can a released reservation key be reused to create fresh work?
9. Are cached tokens counted as a subset of input tokens?
10. Can logs or manifests expose obvious secret-valued fields?

## Findings and resolutions

### P3-D1 — Idempotency-key conflict

**Risk:** A retry could reuse a key for a different event and silently return the wrong result.

**Resolution:** Existing event type and canonical payload must match exactly. Conflicting reuse raises IdempotencyConflict. The idempotency key is included in the event hash.

### P3-D2 — Legacy hash compatibility

**Risk:** Adding idempotency metadata could invalidate old event hashes.

**Resolution:** Legacy events with no idempotency key retain their original hash material. New keyed events include the key in the hash material. The schema migration adds the nullable column and a partial unique index.

### P3-D3 — Snapshot tampering or stale anchor

**Risk:** A snapshot could be modified or refer to a missing/altered event sequence.

**Resolution:** Snapshot payload, identity, projection name, event sequence, event hash and timestamp are hashed. Verification checks both the snapshot hash and the event chain prefix. Snapshots are immutable at the SQLite trigger layer.

### P3-D4 — Replay after checkpoint

**Risk:** A restored graph could omit events that arrived after the snapshot.

**Resolution:** Graph restore loads the verified projection state, restores its sequence offset, then replays all later events.

### P3-D5 — Concurrent budget overspend

**Risk:** Parallel workers could all pass a preflight check against the same remaining budget.

**Resolution:** Reservations use BEGIN IMMEDIATE, include outstanding reservations in the calculation, and atomically insert before releasing the write lock. Concurrent tests verify no overspend.

### P3-D6 — Sensitive metadata leakage

**Risk:** Provider or credential metadata could enter JSONL logs or usage records.

**Resolution:** Structured logs and usage metadata redact values under sensitive key names. Run manifests accept explicit safe config and redact sensitive-key values before hashing and writing.

### P3-D7 — Reservation key reuse after release

**Risk:** Reusing a previously released or expired reservation key could return a dead reservation and create confusing retry semantics.

**Resolution:** Released/expired reservation keys are terminal and cannot be reused. Expired reservations may still be settled to account for work already performed, but they cannot admit new work.

### P3-D8 — Snapshot graph collision

**Risk:** A snapshot could overwrite a node ID owned by another typed graph.

**Resolution:** Snapshot loading validates unique node IDs, graph kind, edge endpoints, and cross-graph ID ownership before replacing projection state.

## Deferred items

- The event hash chain is tamper-evident only relative to a trusted checkpoint; it is not a digital signature or remote transparency log.
- Usage budgets are enforced on reservations; actual settlement may exceed an estimate after a provider call has already occurred. The overrun is recorded and affects subsequent reservations.
- Key-name redaction cannot detect secrets embedded in arbitrary free-text values. Callers must not put credentials in free-text metadata.
- The review was performed in-session, not by an independently spawned external agent.

## Acceptance

P3 is accepted for the prototype: snapshots, idempotency, concurrent budget reservations, usage projection, structured logs and run manifests are implemented and covered by automated tests.
