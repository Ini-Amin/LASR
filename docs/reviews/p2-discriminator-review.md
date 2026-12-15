# P2 Discriminator Review — Graph Intelligence

- Phase: P2
- Review type: adversarial in-session review, followed by automated regression tests
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Date: 2026-12-15

## Review questions

1. Can two graph domains accidentally expose each other's nodes?
2. Can two repositories with the same relative file names collide?
3. Can a projection be replayed after a crash without duplicate or divergent edges?
4. Are projection timestamps deterministic during replay?
5. Can an old SQLite database be migrated before graph-kind indexes are created?
6. Can a file path or symlink escape the selected repository?
7. Can a changed file leave obsolete symbols or call edges behind?
8. Does the parser overstate call resolution confidence?

## Findings and resolutions

### P2-D1 — Graph-domain contamination

**Risk:** Shared graph tables could make Surface, Evidence, Coverage and Code nodes visible to the wrong retrieval query.

**Resolution:** Nodes and edges carry graph_kind; typed graph wrappers enforce allowed node types; reads and traversals filter by graph kind. Node IDs are globally unique across graph projections and cross-kind collisions are rejected.

### P2-D2 — Projection crash window

**Risk:** A process can crash after applying a reducer but before advancing the projection cursor.

**Resolution:** Reducers use idempotent upserts/deletes. Per-projection offsets advance after each applied event. Replaying the last event is safe. Full rebuild clears only the selected graph kind and replays canonical events.

### P2-D3 — Non-deterministic projection metadata

**Risk:** Using wall-clock time during replay changes projected rows even when the event log is unchanged.

**Resolution:** Projection updated_at uses the original event timestamp.

### P2-D4 — Legacy schema migration order

**Risk:** Creating indexes on graph_kind before adding graph_kind to an existing 0.1/0.2 database makes startup fail.

**Resolution:** Graph-kind columns are migrated before graph-kind indexes are created. A legacy-schema migration regression test covers the upgrade path.

### P2-D5 — Repository path escape

**Risk:** Symlinks and path traversal could make a source indexer read files outside the selected repository.

**Resolution:** Git snapshotting skips symlinks and verifies resolved paths remain beneath the repository root. Indexing repeats the containment check and verifies the content hash did not change between snapshot and read.

### P2-D6 — Stale symbols after edits

**Risk:** Incremental indexing could leave old functions or call sites in the graph.

**Resolution:** Nodes for a file are removed before the changed file is re-indexed; deleted files remove their entire path-scoped subgraph.

### P2-D7 — Repository identity collision

**Risk:** Two repositories containing the same relative path could overwrite each other's file and symbol nodes.

**Resolution:** CodeGraph node IDs include a stable hash of the canonical repository root.

### P2-D8 — Overclaiming semantic call resolution

**Risk:** A lexical match is not proof of a resolved call in dynamic Python.

**Resolution:** Call edges are emitted only for a unique local short-name match. Calls are attributed to their qualified enclosing symbol. This is explicitly not a full semantic Code Property Graph.

## Deferred items

- CFG, data-flow and taint analysis are not implemented.
- Only Python is supported by the Tree-sitter adapter.
- CodeQL and Joern are not launched by LASR; integration remains deferred.
- The review was performed in-session, not by an independently spawned external agent.

## Acceptance

P2 is accepted for the prototype: typed graph isolation, deterministic event reducers, per-graph replay checkpoints, legacy schema migration, Git content snapshots, and incremental Python declaration/call indexing are implemented and covered by tests. The CodeGraph should be treated as an AST plus conservative lexical call graph, not a complete CPG.
