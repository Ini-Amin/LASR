# Native evaluator and retrieval: current evidence

## Correct interpretation of the older fixture score

The earlier six-case scripted fixture launcher demonstrates successful input
placement and row effects in the local HTTP test application. It does **not**
prove that LASR discovered those parameters or verified them through its native
verifier. Do not use its fixture TP/TN counters as LASR precision, recall, or
benchmark sensitivity.

## Actual active verifier

Evidence: [default verification](../artifacts/verifier-evaluation/default-verification.json)
and [selected package comparison](../artifacts/verifier-evaluation/selected-payload-comparison.json).

- A valid scope and the trusted local TLS certificate are used directly by
  `lasr.exploit_verifier.verify_sqli`.
- The actual verifier recognized an error-based SQL response on the labelled
  positive endpoint. It is not told that a particular row name is the oracle.
- The default path uses the built-in payload generator. Source catalogs are not
  implicitly imported by the verifier.
- `payload_package` now allows explicitly attributed source entries without
  replacing the verifier's transport, pairing, timing, and error logic.
- One selected baseline payload and one selected current payload were actually
  delivered to the same labelled-positive case. Each produced two requests
  (baseline plus probe) and an `error_based` signal. Their binary outcome was
  the same. This is an A/B test of the input path, not an improvement claim for
  the entire payload corpus.

Files and regression anchors:
[exploit_verifier.py](../src/lasr/exploit_verifier.py),
[evaluate_verifier.py](../scripts/evaluate_verifier.py),
[evaluate_verifier_packages.py](../scripts/evaluate_verifier_packages.py),
[test_verifier_payload_package.py](../tests/test_verifier_payload_package.py).

## Actual native flow, with real claims and input binding

Evidence: [native flow controls](../artifacts/verifier-evaluation/native-flow-controls.json),
[local SQL fixture](../tests/fixtures/local_sql_app.py),
[native flow evaluation](../scripts/evaluate_real_flow.py),
[native flow tests](../tests/test_native_active_flow.py).

The flow uses `HarnessAdapter.create_run`, `add_intent`, and `claim`. The native
execution bridge delegates `exploit_verify` to that same configured adapter.
Missing adapters, missing leases, invalid scope, and mismatched run identities
are rejected. The bridge does not mint claims or establish a wider scope.

The local HTML root contains two query-parameter links. `run_recon_stage`
invokes the actual recon tool, which extracts the `password` query field from
those links. Discovery does not read the Java implementation. This is a
scripted, driver-selected SQLi objective, not a claim that an autonomous LLM
chose the attack plan independently.

The loopback fixture uses real SQLite:

- one endpoint concatenates input into SQL;
- one endpoint executes `WHERE username = ? AND password = ?` with user input.

A benign startup gate checks both paths before probes are allowed. Correct
handles receive benign `lab`, `1`, and `'`. The parameterised control reaches
the query with user input, returns 1/0/0 rows respectively for those three
inputs, and returns no SQL error. The native adapter confirms no finding on
that control.

Instrumented transport initially also proved why an early control was broken:
the shared SQLite connection had been initialized on one thread but the HTTP
handler used another. Both endpoints received that thread error, whose text
matched the verifier's SQL-error pattern. Explicitly sharing the connection
with the handler thread and gating on benign startup health resolved the
fixture bug. The transport evidence was preserved rather than weakening the
oracle to make the control pass.

Optional TLS trust is forwarded only when explicitly configured. If no CA file
is provided, the outgoing request arguments remain backward-compatible with
other verifier modes. `prototype_pollution` dispatch is now mapped only to
parameters its actual function accepts.

## Retrieval in the orchestration path

The advisor emits callable read operations for typed sources, and those calls
are available through the existing `research_knowledge` path. They resolve to
actual verified source records. The raw lexical ranking is retained; no score
boost is invented just to favour a typed result. Where the family query has no
match, a bounded exact-family lookup can help (for example, `graphql` rather
than a generic `batching` formulation). Full-document readers remain available
for areas that have no typed node.

Canonical functional graph identifiers are used for knowledge entries, expert
records, and taxonomy reads. The original source records, hashes, licensing,
and mandatory attribution remain unchanged. This is no longer an isolated CLI
utility, though a broad quality improvement for all hunting domains is still
an unmeasured future claim.

## Protocol exposure versus vulnerability

See [protocol surface audit](protocol-surface-audit.md). Actual local checks
established an HTTPS/HTTP1.1 endpoint, a native HSQLDB listener, and a Tomcat
control listener. There was no LDAP listener and no WebSocket application
endpoint; HTTP/2 was not negotiated on the benchmark HTTPS endpoint. Opening
those sockets is not by itself a vulnerability. No control or database mutation
was performed.

LASR has guarded specialized HTTP/2 and WebSocket transports. Native guarded
HSQLDB/LDAP-wire clients remain absent and are not claimed. HTTP-delivered
SQL/LDAP injections are separate from native protocol clients.

## Explicit limits

- There is no full-suite precision, recall, false-positive-rate, or autonomous
  discovery score from this work.
- The DB-parameterised control is strong evidence for its bounded fixture; one
  weak safe-labelled OWASP case is not converted into a significant TNR score.
- The scripted recon-to-adapter path is not presented as full autonomous
  end-to-end LLM hunting or standalone replay/judge evaluation.
- Original source bytes and attribution still matter. Functional identifiers
  do not erase mandatory legal provenance.
