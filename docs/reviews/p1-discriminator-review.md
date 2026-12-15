# P1 Discriminator Review — Context Quality

- Phase: P1
- Review type: adversarial in-session review, followed by automated regression tests
- Status: **PASS WITH DOCUMENTED LIMITATIONS**
- Date: 2026-12-15

## Review questions

1. Can stale evidence silently enter optional context?
2. Can mandatory scope/constraints be dropped to satisfy a token budget?
3. Can a compacted digest be mistaken for original evidence?
4. Is token accounting represented honestly?
5. Is retrieval deterministic and reproducible?
6. Can graph ranking expand without a bound?
7. Can invalid embedding values poison ranking?
8. Does replay capture the configuration that determines selection?

## Findings and resolutions

### P1-D1 — Mandatory context budget overflow

**Risk:** A compiler that truncates mandatory items can silently omit authorization or constraints.

**Resolution:** Mandatory items and their dependency closure are retained even when they exceed budget. The plan sets over_budget and emits a warning. The caller must handle the overrun; it is never silently clipped.

### P1-D2 — Stale dependency hidden by a fresh parent

**Risk:** A fresh candidate may depend on an item tied to an old source revision.

**Resolution:** Optional candidates with stale dependencies are excluded. Stale dependencies required by mandatory context remain visible with a STALE marker and warning.

### P1-D3 — Digest confused with proof

**Risk:** Summaries may lose details or distort meaning.

**Resolution:** Compaction is extractive, rejects mandatory/stale inputs, labels output as a derived digest, and retains source IDs. A digest is not original evidence.

### P1-D4 — Token count presented as exact

**Risk:** Character estimates can materially differ from provider tokenization.

**Resolution:** Tokenizer metadata is attached to each ContextPlan. The default is explicitly approximate; optional tiktoken and Transformers adapters and an injected provider counter are available.

### P1-D5 — Retrieval ranking and replay

**Risk:** Non-deterministic retrieval can make regressions hard to reproduce.

**Resolution:** BM25, RRF tie-breaking, graph distance, and context selection use deterministic ordering. Replay records preserve input items, retrieval scores, tokenizer identity/exactness, diversity configuration, warnings and expected selection.

### P1-D6 — Unbounded graph traversal

**Risk:** A graph query could pull an unbounded neighborhood into context.

**Resolution:** Graph-aware retrieval requires an explicit maximum depth and returns only item IDs mapped to nodes in that bounded neighborhood.

### P1-D7 — Invalid embedding values

**Risk:** NaN or infinite vector values can destabilize cosine ranking and result ordering.

**Resolution:** Embedding dimensions and finite values are checked. Zero/negative cosine matches are not admitted into semantic ranking.

### P1-D8 — Missing dependencies

**Risk:** A candidate with an unresolved dependency could be selected without its provenance.

**Resolution:** Optional candidates with missing dependencies are skipped and a warning is emitted. Mandatory context remains present and reports the missing dependency.

## Deferred items

- Exact tokenizer integration is model-specific. tiktoken and locally cached Transformers adapters are shipped; official provider SDK counters can be injected.
- Sentence Transformers is optional and local-only by default. No embedding model is downloaded by the core runtime.
- BM25 and lexical Jaccard are baseline algorithms; benchmark against domain corpora before changing ranking weights.
- The review was performed in-session, not by an independently spawned external agent. Automated tests are the reproducible evidence.

## Acceptance

P1 is accepted for the prototype: tokenizer abstraction, lexical/semantic/graph retrieval fusion, budget-aware context compilation, replay, benchmark and review artifacts are present. The benchmark is a synthetic regression fixture, not evidence of production-grade retrieval quality.
