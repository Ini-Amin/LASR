# Scope correction and expansion results

The earlier fixture-only reporter is **not** a measurement of LASR detection
accuracy. Its source-mapped request driver does not use native verifier or
autonomous parameter discovery. Keep its raw observations as transport evidence,
not as LASR precision or recall. Native replacement evidence is in
[native-evaluation.md](native-evaluation.md).

The knowledge and runtime expansion below is retained for comparison with the
new native flow and canonical functional knowledge identifiers.

# Expansion: copied packs → tested native behavior

Starting point: commit `4e86a4c` (`Add skill packs and ground-truth security evaluation`). Expansion work is on branch `lasr/ground-truth-expansion`; worker artifacts were validated independently before integration.

## What was actually added

| Area | Before | Implemented and tested now |
|---|---|---|
| Pojun | 11 JSON files returned as indistinct knowledge blobs | **33 typed entry IDs** derived from every entry across 11 domains. Read an exact object with source index/adjacent neighbors and verified hashes; no fabricated review, source or reviewer fields. `search_pojun` returns typed IDs directly. |
| Plumb roster | Roster, `AGENTS.md` and checks were independent text hits | **51 typed experts** resolve using the real roster to the checked AGENTS/checks. Four accurately curated contextual playbooks can follow; unknown expert/context fails explicitly, never falls back to the whole corpus. |
| ARTEX | Four small JSON maps | Exact lookup for **12 CWE / 12 ATT&CK / 10 WSTG records**. No claim of full MITRE/CWE/OWASP coverage. `CWE-862` is a real resolved test case. |
| Bounded relations | Pack searches/read operations did not provide graph expansion | **118 typed nodes / 290 edges**, BFS with cycle detection, depth 4 / 64 nodes / 256 edges. Missing and skipped dependencies are reported rather than silently ignored. |
| Actual public seam | None for typed nodes | `lasr packs resolve <reference>` and `read_pack(operation=...)` support Pojun entries/search, Plumb experts, ARTEX, and bounded expansion. Document text remains inert: `"executable": false`, with no upstream control-plane or scripts imported. |
| Runtime trust for official app | Ad hoc local cert handling | `lab_tls_ca_file` is limited to HTTPS loopback with verification of chain and hostname. Untrusted local CA fails before success; a pinned CA works. CA fingerprint participates in the observation fingerprint, not global TLS bypass. |
| Frozen real runtime | Re-clone/Maven builds produced intermittent 404/500 | `lab/owasp/Dockerfile` pins source `67d02cba…`, the Maven/JDK image digest, Tomcat 9.0.124, WAR and HSQLDB 2.7.4. It builds once at image build; run does not invoke Maven or refresh dependencies. `runTomcat.sh` initializes the local HSQL listener before Catalina, provides cleanup, and readiness has to be HTTP 200 before evaluating payloads. |

The graph sources are [pack_graph.py](../src/lasr/pack_graph.py), the generated [pack_relations.json](../src/lasr/data/pack_relations.json), [build_pack_graph.py](../scripts/build_pack_graph.py) and its real-source tests. Regenerate/validate with:

```bash
PYTHONPATH=src python scripts/build_pack_graph.py --check
PYTHONPATH=src python -m pytest tests/test_pack_graph.py tests/test_pack_graph_integration.py -q
```

No original Plumb/Pojun/redcat/Artex/Decepticon bytes were modified. The graph worker verified all 232 original pack-file hashes at the baseline inventory and after expansion. It does not claim redcat/Decepticon execution, a universal orchestrator or full upstream dependency closure.

## Runtime result: real class/connector breadth, not generic sink FLOODING

The live evaluator now validates the cases **against the checked-in Java source** rather than treating every field as a standard `GET param`. Seven selected cases, six true and one weak false label, were exercised against the same frozen image. All expected marker/encoding cases ran once with benign counterparts. Each detected positive required the complete controlled row effect; non-classified responses fail the run rather than re-energizing FNs/TNs.

| Case | Explicit request placement used |
|---|---|
| BenchmarkTest00026 | query parameter |
| BenchmarkTest00512 | POST form, `application/x-www-form-urlencoded` |
| BenchmarkTest00845 | raw query component, exactly once URL-decoded by servlet |
| BenchmarkTest01008 | `BenchmarkTest01008` cookie, actual cookie lookup and URL decode |
| BenchmarkTest01094 | `BenchmarkTest01094` header, first match and URL decode |
| BenchmarkTest01211 | `BenchmarkTest01211` header; only fixed username is prepared/bound, tainted password remains injectable |
| BenchmarkTest00430 | weak source-labelled safe control; it discards/replaces the request-derived operand before SQL |

**Two independent parent-run repeats of the expanded evaluator**:

- `valid_measurement: true`
- **TP = 6, FP = 0, FN = 0, TN = 1**
- `unclassified = 0` (no missing 404/500/transport/control outcomes)
- **15 HTTP observations**, including the separate benign baselines and safe controls
- no HTTP-status-only, reflection-only or substring-only positives
- **no tokens in the report evidence**
- image identity `sha256:3421d2ff371c558c6027ecaf9328926d807b488e22aafab09daae9ce031a94aa`

Read the compact result/proof summary: [expanded-evaluation.json](../artifacts/owasp-official/expanded-evaluation.json). Its selected safe-looking denominator is 0 TP / 0 FP; this is not a specificity rate or a replacement for the investigation's negative findings.

The current command on a running frozen target is:

```bash
PYTHONPATH=src python scripts/owasp_repro.py \
  --benchmark-root /tmp/benchmark-java \
  --base-url https://localhost:8443/benchmark \
  --tls-ca-file /tmp/lasr-owasp-tls/ca-bundle.pem \
  --container lasr-owasp-frozen \
  --out /tmp/lasr-client-artifacts/expanded-official-parent-repeat.json
```

The CLI runner defaults to these six positives plus the weak control. An explicit `cases=` tuple lets the smaller original four/five-request regression experiment run without changing its subset or scopes.

## Comparisons that are supported by the data

- **Meaningful copy improvement:** typed entry selection and sources are proven usable, instead of 11 blobs and a roster dumped into lexical text. Graph freshness and missing-waypoint reports are measurable.
- **Runtime breadth:** from one initial SQLi positive with a weak safe case to **six** successes spanning query/form/raw-query/cookie/header inputs, on an actually frozen image. The header/form output's extra columns (`UserNN,password`) are parsed as table rows rather than expected single-line text.
- **Operation contracts:** readiness, exact test ID, exact parameter name, explicit decoding location, source SHA, immutable image identity, transport/errors and known row effects are all preserved. A baseline that does not pass blocks measurement: invalid is not translated into a great negative rate.
- **All selected relevant regression suites passed**, including graph consumer/public-tool tests, the old smaller adapter run, source-mismatch guards and actual report provenance. CLI tests execute this checkout through `PYTHONPATH=src` so it does not accidentally use an older editable installation elsewhere on the host.

## What is not proved

- Six positive SQLi cases and one weak control **are not** a full-suite recall, a balanced precision/recall estimate, or proof of generalized OWASP reliability.
- A weaker `TN` here still does not justify a strong TNR claim. The case analysis rejected all examined strong controls because the request operand was discarded/substituted or the label mechanism was a caveat. A correct false penalization requires an observed retained request operand with parameter binding/explicit validation, not simply a negative flag from the CSV.
- This driver does not yet prove autonomous LLM discovery: the evaluated payload and case placements were declared from reviewed actual source cases. It validates the actual LASR HTTP scope/evidence pipeline and the newly typed knowledge subsystem; it does not imply that every planner/LLM can infer all placements correctly from arbitrary targets.
- Repeat construction and digest records contribute reproducibility evidence, but no bitwise-deterministic rebuild of the container image was claimed (`mvn` timestamps/caches can differ). It is pinned source/runtime and image identity, not a signed supply-chain attestation.
- The earlier self-authored activation-suite remains a narrow regression study rather than an OWASP quality benchmark: `docs/owasp-benchmark.md`. The real current measurement is the small official-positive/control experiment here, not full-corpus precision.

## Next defensible increments

1. Reuse the same frozen image for a larger labelled subset with **verified** literal input source locations. Do not blindly sweep 922 payloads or add fake "safe" endpoints.
2. Obtain at least a few strong safe controls via a separately reviewed source, and instrument executed SQL bindings where permitted. Do not replace missing controls with trace/status/parser heuristics.
3. Use the typed graph to *select* relevant raw questions/reference cards from observed application context, then compare that selection to a base payload set. Score actual demonstrated effects and safe failures, not the number of cards/read calls.
4. For broader completion, validate workflow class handling beyond this SQLi expansion with real application paths whose input and output contracts match the framework capabilities (including local genuine JSON/GraphQL/auth scenarios). Do not infer support from documentation alone.

All changes for this phase are currently uncommitted in the expansion worktree. The earlier committed baseline (`4e86a4c`) was not overwritten by expansion edits.
