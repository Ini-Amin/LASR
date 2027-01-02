# Frozen local OWASP Benchmark Java lab

**Non-production, intentionally vulnerable, loopback-only target.** This lab runs
the official application; it does not change Oracle labels, servlet code, SQL,
or vulnerability expectations. The sole target fixture replacement is the
expired 2015 localhost TLS keypair.

## Frozen identities

| Component | Pin/source |
|---|---|
| BenchmarkJava | `67d02cba2a29c55ad04dc8f721a178b96cc51204` |
| Official labels | `expectedresults-1.2.csv`, SHA-256 `1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1` |
| Build and runtime image | `maven:3.9.11-eclipse-temurin-17@sha256:e4a7ace3dc0d645ed97f8d9ad0b0d3f0b14fa8d150138f27f116d7105a639b82` |
| JDK | Eclipse Temurin `17.0.17+10` in that image |
| Tomcat | `9.0.124`, version resolved by the pinned source POM and frozen into the image |
| HSQLDB | `2.7.4` JAR from that build's pinned dependency graph |
| Local image tag | `lasr/owasp-benchmark:67d02cba` (the report also records the immutable image ID) |

The Dockerfile fetches only the requested commit, creates the `origin/master`
reference required by Spotless at that same commit, checks it after checkout,
compiles/packages the WAR once, installs Tomcat at build time, and does not run
Maven at container startup. It records the WAR, HSQLDB JAR, labels, every Tomcat
file, JDK/Maven versions, and source revision under `/opt/owasp`. The evaluator
runs `sha256sum --quiet -c` against these manifests before accepting a valid
measurement. A Maven cache is a build-speed optimization, not a runtime input.

The final image intentionally contains **no TLS private key**. Java remains in
this Maven image to avoid substituting an unverified JRE base; `/usr/bin/mvn`
being present does not make it part of runtime dependency resolution.

## Initial requirements and process behavior

1. Docker with BuildKit, network access during the one-time source/dependency
   build, and permission to run a local container. Runtime needs no Internet.
2. The official source clone at `/tmp/benchmark-java` for independent ground
   truth verification. The evaluator rejects any other commit, a different
   label hash, or tracked changes other than the allowed `.keystore` TLS fixture.
3. A currently valid lab keystore and CA bundle at
   `/tmp/lasr-owasp-tls/{benchmark.keystore,ca-bundle.pem}`. The key alias must
   be `tomcat`, password `changeit`, and SANs must include `localhost` and
   `127.0.0.1`. TLS chain and hostname verification stay enabled.
4. Python 3.11+ and the LASR checkout at commit `4e86a4c` or newer, providing
   `HarnessAdapter#create_run`, `claim`, and `observe_http(lab_tls_ca_file=...)`.

The upstream Cargo profile launches `org.hsqldb.Server` and Tomcat as separate
processes. `runTomcat.sh` preserves that architecture and starts HSQLDB with:

- loopback `127.0.0.1:9001`;
- file `/opt/owasp/data/benchmark.db`;
- database alias `benchmarkDataBase`.

It waits for the HSQL listener before invoking the official `catalina.sh run`.
Then the bounded Java setting is 1 GiB rather than the upstream `-Xmx8G`.
HSQL readiness alone is **not** application readiness.

The official `src/config/web.xml` declares `jdbc/BenchmarkDB`. The WAR's
`META-INF/context.xml` links that name to the global
`jdbc/ApplicationContext_BenchmarkDB`, whose official Cargo `server.xml` uses
`jdbc:hsqldb:hsql://localhost/benchmarkDataBase...`. The same pinned HSQL JAR
is on Catalina's common classpath for global JNDI and in the unmodified WAR.
`DatabaseHelper` creates and populates its own USERS/EMPLOYEE tables on first
use; a failed first request can therefore be an initialization failure, not a
vulnerability result. The
CLI uses a positive HTTP-200/result-marker/empty-baseline gate and never converts
404, 500, HTTP 000, TLS failures, or malformed bodies into safe cases.

## Build and run on the host loopback

This uses Docker host networking because the **official connector already binds
only `127.0.0.1:8443`**. No connector address, web.xml, or route is changed.

```sh
cd /home/amen/Downloads/opencodejb/LASR-ground-truth-expansion

docker build \
  --build-arg BENCHMARK_COMMIT=67d02cba2a29c55ad04dc8f721a178b96cc51204 \
  -t lasr/owasp-benchmark:67d02cba lab/owasp

docker run -d --name lasr-owasp-frozen \
  --network host \
  --memory 2g --pids-limit 256 \
  --cap-drop ALL --security-opt no-new-privileges \
  --volume /tmp/lasr-owasp-tls/benchmark.keystore:/opt/.keystore:ro,Z \
  lasr/owasp-benchmark:67d02cba

docker logs -f lasr-owasp-frozen
```

Wait for Catalina deployment, then run the evaluation from the host:

```sh
cd /home/amen/Downloads/opencodejb/LASR-ground-truth-expansion
PYTHONPATH=src python scripts/owasp_repro.py \
  --benchmark-root /tmp/benchmark-java \
  --base-url https://localhost:8443/benchmark \
  --tls-ca-file /tmp/lasr-owasp-tls/ca-bundle.pem \
  --container lasr-owasp-frozen
```

The default output is a unique `/tmp/lasr-client-artifacts/owasp-repro-*.json`
with a sibling event DB and `.container.log`. An explicit `--out
/tmp/lasr-client-artifacts/repro.json` is also supported. The return code is
zero only when all required requests, image checks, and controls are valid;
`2` means the measurement is invalid. A detector miss on a healthy target is a
valid FN, not an execution failure.

Useful identity/failure inspection:

```sh
docker inspect lasr-owasp-frozen
docker image inspect "$(docker inspect -f '{{.Image}}' lasr-owasp-frozen)"
docker logs --timestamps lasr-owasp-frozen
docker exec lasr-owasp-frozen sh -c \
  'sha256sum --quiet -c /opt/owasp/runtime-files.sha256'
```

Cleanup (including its anonymous HSQL data volume):

```sh
docker rm -v -f lasr-owasp-frozen
```

## Source-mapped case expansion

`CaseSpec` validates the selected case ID, route, label category, and literal
request source from the actual checked-in Java—without inventing alternative
cookies, JSON forms, arbitrary headers, or parameter aliases. `source_identity`
rejects invalid fields before any request is emitted. The driver defaults to:

| Case | Input form and parameter, validated against current Java |
|---|---|
| `BenchmarkTest00026` | GET `BenchmarkTest00026` query parameter |
| `BenchmarkTest00512` | POST form `BenchmarkTest00512` |
| `BenchmarkTest00845` | raw `BenchmarkTest00845=<query component>`; `request.getQueryString()` plus URL decoding |
| `BenchmarkTest01008` | `BenchmarkTest01008` cookie plus URL decoding |
| `BenchmarkTest01094` | `BenchmarkTest01094` header, first match plus URL decoding |
| `BenchmarkTest01211` | `BenchmarkTest01211` header plus URL decoding; fixed username binding does not sanitize password |
| `BenchmarkTest00430` | weak source-labelled query-parameter case; the source replaces/discards the request operand |

A unique benign value is exercised for each positive case before its payload; no
privileged fixture effect is allowed in baseline. Injected-name effects are
recognized by full controlled username rows, including table/comma-separated
names from the `Statement` output overload—not just literal row text or an HTTP
status. Source-class mismatches are denied for any `CaseSpec` route, category,
method, placement or alias that disagrees with source. An explicit `cases=(...)`
tuple keeps the earlier smaller repro subset testable without changing its
scope; an empty subset or removing the labelled control is invalid.

**Outcomes from two independent parent-run reproductions of the expanded run:**
`valid_measurement=true`, `TP=6`, `FP=0`, `FN=0`, `TN=1`, zero unclassified,
and 15 actual HTTP observations including the readiness and repeated benign
controls. The reported TN is a weak source-labelled case and is **not** basis
for a strong TNR claim. Evidence: `artifacts/owasp-official/expanded-evaluation.json`.

## Original exactly-two-case transport repro

Only these two pre-approved GET parameter shapes were used in the initial smoke test:

| Phase | Case and official label | Parameter | Admissible effect |
|---|---|---|---|
| Readiness | `BenchmarkTest00026`, `sqli,true` | `BenchmarkTest00026=x` | HTTP 200, official result marker, no privileged fixture rows |
| Safe baseline | `BenchmarkTest00430`, `sqli,false` | `BenchmarkTest00430=x` | HTTP 200, official result marker, no privileged fixture rows |
| Positive | `BenchmarkTest00026`, `sqli,true` | `' OR '1'='1` | Exact USERS fixture effect `User01`, `User02`, `User03`, `foo` |
| Negative control | `BenchmarkTest00430`, `sqli,false` | identical payload | No exact-row effect |

Every request uses a real file-backed `EventStore`, `create_run`, an explicit
intent, `claim`, and `observe_http` with the scoped CA. Redirects and automatic
HTTP retries are disabled. Each unclassified request is named in the JSON with
its status/reason/evidence reference. A failed readiness gate skips the remaining
injection/control plan and lists every skipped case explicitly. No additional
case IDs or parameter shapes are inferred from CSV labels alone.

**Scope limit:** the documented cases are source-qualified SQLi checks only,
not full-suite recall. Positive-case findings and the weak source-labelled
control cannot support a universal OWASP Benchmark score or a strong TNR.
The report retains image/config identity and Catalina/HSQL logs for the target
actually exercised so that an earlier HTTP-200 observation is not silently
reused as proof for a later container.

## Validated local run (not a suite score)

The frozen image was actually built and run once for four measured requests:

- image `sha256:3421d2ff371c558c6027ecaf9328926d807b488e22aafab09daae9ce031a94aa`;
- WAR SHA-256
  `327a882eab317aad632aa60f6808a0f9d67fcada54bf24d09a48ddebe1cdb201`;
- container `5c8af4fbe6343885b053516e4dc38ee60195a7e71c53e2f7634f150f0e2e2936`;
- readiness and safe baseline both HTTP 200 / result marker / no fixture rows;
- 00026 positive: HTTP 200 with `User01`, `User02`, `User03`, `foo`, hence TP;
- 00430 negative: HTTP 200 with no exact fixture rows, hence TN;
- a later direct CA-verified 00026 benign request again returned HTTP 200;
- zero unclassified observed requests; denominator = one TP case + one TN case.

Evidence (inspect locally, do not rely on it indefinitely as a valid cert):

```text
/tmp/lasr-client-artifacts/frozen-official-repro.json   # report, SHA-256 below
/tmp/lasr-client-artifacts/frozen-official-repro.db     # real adapter events
/tmp/lasr-client-artifacts/frozen-official-repro.container.log
/tmp/lasr-owasp-container-inspect.json
/tmp/lasr-owasp-image-inspect.json
/tmp/lasr-owasp-runtime-validated.*.log
/tmp/lasr-owasp-build.*.log
/tmp/lasr-owasp-runtime.9Ikj3O.log                     # failed key-path attempt
```

The successful report SHA-256 is
`29bc75fcb28b78b462657d3bae0d0dbf0cdb5a59ac6643a0d13740d0887d0b4f`.
Run `sha256sum --check` against that value to detect changes. The
`.container.log` catches Catalina's HSQLDB-Server PID stderr; this does not
affect scoring but should be read before treating any error log as benign.

The earlier Maven-at-runtime PID 326 ended with exit 137 before Catalina
startup; its log reached only HSQL initialization. The old stale target is
gone, so its historical intermittent HTTP 404/500 responses **have not been
root-caused or shown to be fixed**. No 404/500 occurred in this small run, but
that is not a stability demonstration. Initial lab delivery failed at Cargo
script execute bits, then at `/opt/.keystore`'s actual Catalina path and its
unlabelled SELinux bind mount; corrected run commands are shown above.

The supplied lab keystore is explicitly temporary. Rebuild with the same
source/runtime pin but provision a new non-production key when it expires. A
future SSL failure invalidates readiness; it never creates TN observations.
