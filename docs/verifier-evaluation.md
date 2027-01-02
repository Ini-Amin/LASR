# Real LASR verifier on frozen OWASP Benchmark

## Scope and result

This is a **directed, single-case test of the actual
`lasr.exploit_verifier.verify_sqli` function**, not scanner discovery, a custom
HTTP client, or an OWASP Benchmark suite score. The selected endpoint is the
independently labelled SQLi-positive `BenchmarkTest00026`.

The completed run confirmed that positive through one error-based finding:

| Actual verifier output | Value |
|---|---|
| `confirmed` / `confidence` | `true` / `medium` |
| `finding_count` | 1 |
| `signals` | `["error_based"]` |
| Finding | `sqli_error_based`, payload `'`, matched `SQLException` |
| Finding metadata | high severity, `CWE-89`, `A03`, `WSTG-INPV-05` |
| Verifier handoff assessment | valid completed directed measurement; no blockers |

The report does **not** compute precision, recall, a false-positive rate, FN/TN
counts, or a full/partial OWASP percentage. No safe negative case was executed,
so verifier specificity and false positives are **not measured** by this run.
The finding's CVSS 9.8 is the verifier's own `template-confirmed` value, not an
independent impact measurement.

## Frozen identities and evidence

- Parent worktree base: `4e86a4c273dff14c228d6248fb41ee1612c600a8`.
- Measured LASR function source: the parent expansion checkout's
  `src/lasr/exploit_verifier.py`, SHA-256
  `6968b8a3e33b64de6088788b1430f2dda39ed83270c9828bab6656be0aa10b78`.
  Its optional `lab_tls_ca_file` parameter had not landed in this task
  worktree; the command below deliberately imports that integrated source.
- Official Benchmark source commit:
  `67d02cba2a29c55ad04dc8f721a178b96cc51204`.
- Official label row: `BenchmarkTest00026,sqli,true,89`; expected-results
  SHA-256 `1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1`.
  The evaluator reads this CSV row only. It does not read target Java or raw
  SQL source to choose a payload.
- Frozen container: `lasr-owasp-frozen`; configured image
  `lasr/owasp-benchmark:67d02cba`; exact image ID
  `sha256:3421d2ff371c558c6027ecaf9328926d807b488e22aafab09daae9ce031a94aa`.
  Image labels pin Tomcat 9.0.124 and HSQLDB 2.7.4.
- Host-network listener: `127.0.0.1:8443`. An initial preflight used the stale
  `18443` endpoint from the older pilot and recorded 31 connection-refused
  control attempts. Those were treated as unclassified readiness failures,
  never verifier misses or negative controls. Container inspection corrected
  the endpoint; benign trusted HTTPS readiness then returned HTTP 200 with the
  19-byte response `Your results are:`.
- CA bundle: `/tmp/lasr-owasp-tls/ca-bundle.pem`, SHA-256
  `1de95c385cb7d54aea41c301b15e73cc727282abc3982dbcd406457e06e3fd5a`.
  Chain and hostname verification remained enabled; there was no
  `CERT_NONE`/insecure TLS bypass.
- Full machine-readable run: `/tmp/lasr-real-verifier-result.json`.

## Exact actual invocation

The runner calls the function directly. Its generator/observation hooks only
capture arguments and delegate unchanged to the original LASR functions; they
do not synthesize responses or replace the verifier.

```python
from lasr.exploit_verifier import verify_sqli

result = verify_sqli(
    url="https://localhost:8443/benchmark/sqli-00/BenchmarkTest00026",
    parameter="BenchmarkTest00026",
    run_scope=["https://localhost:8443"],
    intent_scope=["https://localhost:8443"],
    inject_in="query",
    method="GET",
    dbms="mysql",
    columns=4,
    delay=2.5,
    baseline_value="1",
    max_payloads=16,
    timeout=10.0,
    max_bytes=262144,
    lab_tls_ca_file="/tmp/lasr-owasp-tls/ca-bundle.pem",
)
```

Every one of the 17 verifier requests passed these programmatic checks:

- scheme/host was `https://localhost`;
- both frozen run and intent scopes were exactly `https://localhost:8443`;
- the supplied CA path reached `perform_observation` on every call;
- each returned probe linked to a real captured request;
- finding count and `confirmed` matched the actual findings;
- the baseline plus 11 returned probe records respected `max_payloads=16`.

The benign verifier baseline returned HTTP 200. There were no redirects or
retries and no unclassified events in the final completed run.

## Candidate selection and actual HTTP outcomes

`verify_sqli` called the real built-in generator once as
`generate_payloads("sqli", dbms="mysql", columns=4, union_query="", delay=2.5,
marker=<random>)`, producing 23 entries. Selection is internal to the verifier:
baseline, error entries, primary boolean pairs, time, conditional WAF-evasion,
and UNION plus generated NULL controls. The 500 responses below were real
application responses during an otherwise healthy directed run, not safe
controls.

| Path | Actual requests/outcome |
|---|---|
| Baseline | One HTTP 200 request; verifier body 19 bytes |
| Error | `sqli.error.0` (`'`) returned HTTP 500 and `sql_error_signature`; emitted the sole finding and stopped the error stage |
| Boolean | Four HTTP 200 requests (two true/false pairs); no boolean finding |
| Time | One HTTP 500 request; no delay finding (final run delta 1 ms, threshold 1500 ms) |
| UNION | Five HTTP 500 candidate requests; no UNION finding |
| Derived UNION controls | Five HTTP 500 all-NULL requests, captured by request instrumentation but not included in `verify_sqli`'s `probes` list |

Twelve generated entries were not requested: `sqli.error.1` through
`sqli.error.5`, six WAF-evasion entries, and `sqli.oob.dns`. In particular,
`sqli.error.5` (`' OR '1'='1`) was generated but never requested because the
first error finding stopped that stage. Therefore this run makes **no claim**
about that payload's response or extraction effect.

### Data-probe limitations and false-positive limits

- No time or UNION data/extraction finding succeeded. These failed probe paths
  are reported as HTTP-500 observations, not converted into FN/TN or negative
  controls.
- The evaluator's response-differential miss diagnostic is empty because the
  error-labelled OR candidate was not dispatched. It would be incorrect to
  invent a data differential for an unsent candidate.
- The finding echoes `dbms=mysql`, which is the input generator configuration;
  it is not verified DBMS attribution. The frozen image identifies HSQLDB
  2.7.4. The MySQL-specific time/UNION attempts did not establish extraction.
- A successful error-signature match on this known positive does not establish
  specificity on safe endpoints. A separate, independently labelled safe-case
  design is required before making any false-positive claim.

## `attack_catalog.json` is not consumed here

The SQLi verifier and payload generator have no `attack_catalog` import. The
source catalog at `src/lasr/data/attack_catalog.json` contains 103 SQLi entries
and has SHA-256
`e538a7959d90a44861029dfec6b0ac33f389f724a6e1fb71e312a8290909916d`
(Git blob `c991f99eb8eb2bb8a67874bed5f875c29c497de0`). It is not what fed this
run; the 23 entries came from the built-in generator.

An offline exact-string census found only three shared payload strings:

| Built-in ID | Catalog ID |
|---|---|
| `sqli.error.5` | `catalog-0443` |
| `sqli.wafeval.versioned.true` | `catalog-0415` |
| `sqli.oob.dns` | `catalog-0421` |

Exact string overlap is not consumption evidence. `verify_sqli` offers no
`payload_entries` injection argument, so a live built-in-versus-catalog
comparison was **not performed**. A future explicit payload-entry sequence can
reuse this evaluator's frozen case, request capture, scope assertions, and TLS
checks for an honest same-case comparison; monkeypatching a different candidate
set would not establish existing catalog integration.

## Reproduction and validation

Start only the task-owned stopped container when necessary:

```bash
docker start lasr-owasp-frozen
```

Run the direct verifier with the parent's integrated TLS parameter:

```bash
export LASR_INTEGRATED_SRC=/home/amen/Downloads/opencodejb/LASR-ground-truth-expansion/src
PYTHONPATH="$LASR_INTEGRATED_SRC" \
  python scripts/evaluate_verifier.py \
  --out /tmp/lasr-verifier-result.json \
  --readiness-wait-seconds 30
```

Expected CLI summary for the validated frozen target is `status=completed`,
`valid_measurement=true`, `invocation_executed=true`, `confirmed=true`,
`finding_count=1`, and `signals=["error_based"]`. Exit 2 means unclassified or
integration-blocked, not a negative result.

Validation used:

```bash
# Offline contracts and readiness failure handling: 4 passed, 2 skipped.
python -m pytest -q tests/test_verifier_real_lab.py

# Actual fresh call plus captured-report validation (project pythonpath is
# overridden so the integrated parent source wins before it lands here).
PYTHONPATH="$LASR_INTEGRATED_SRC" \
LASR_REAL_LAB=1 \
LASR_REAL_LAB_REPORT=/tmp/lasr-verifier-result.json \
  python -m pytest -c /dev/null -p no:cacheprovider -q \
  tests/test_verifier_real_lab.py

python -m py_compile scripts/evaluate_verifier.py tests/test_verifier_real_lab.py
python -m ruff check scripts/evaluate_verifier.py tests/test_verifier_real_lab.py
python -m json.tool /tmp/lasr-verifier-result.json >/dev/null

git rev-parse HEAD
git status --short
git rev-parse HEAD:src/lasr/data/attack_catalog.json
git hash-object src/lasr/data/attack_catalog.json
docker inspect lasr-owasp-frozen
openssl x509 -in /tmp/lasr-owasp-tls/ca-bundle.pem -noout -subject -issuer -dates
```

Once the TLS change is merged into the import path under test, the usual
`python -m pytest` command needs no parent-source override. Only the three new
files named by the work request are owned here; no existing files are changed
and no commit or push is performed.
