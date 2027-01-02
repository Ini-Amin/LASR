# Offline OWASP payload-pack A/B benchmark

> [!IMPORTANT]
> This document measures activation of synthetic loopback oracles, not real-world vulnerability discovery, TP/FP precision/recall, or overall LASR effectiveness. It is retained as a narrow payload/transport regression study. Do not use its sensitivity percentages as an OWASP score. The independently ground-truthed path is [Official ground-truth evaluation](benchmarks/official-ground-truth.md).

#

## Scope and claim

This experiment compares the initial payload pack at commit `648ec81` with the
current working-tree enrichment. It measures **activation of nine deliberately
vulnerable, synthetic loopback oracles**. It does not measure real-world exploit
recall, severity, production safety, browser execution, or full LASR hunt-agent
quality. In particular, “sensitive” below means that a canonical candidate value
activated the selected local oracle; it does not mean that every non-activating
payload is invalid in every technology context.

The generated measurements are retained in
[`artifacts/owasp-comparison/comparison-report.json`](../artifacts/owasp-comparison/comparison-report.json).
This document is the human-readable interpretation of that run; no outcome is
inferred solely from the fact that a pack became larger.

## Inputs and provenance

The **before** arm reads Git objects directly, never copies of the current files:

```bash
git show 648ec81:src/lasr/data/packs/payloads/<case>.json
git show 648ec81:src/lasr/data/packs/manifest.json
```

The **after** arm reads the working-tree equivalents. All current and baseline
payload JSON files and both manifests are hashed and counted in
`source-inventory.json`. The inventory identified 15 baseline payload files and
22 current files, with 13 changed tracked files, seven new current files, and no
removed files. `crlf.json` and `proto_pollution.json` were unchanged. The two
manifest digests differ.

At final verification the live current manifest differed from the captured current
manifest (`3f45b5bbc15e230b66c1f9b0c25c6eace9cc36728bc635843a5ae9bf5c7a783a`
captured versus `69f752627e652d78404aa49c1b38bd8e364f650a97fff8b62fc3ffe03d75c2ba`
live). The captured current manifest inventory is therefore the provenance
reference for this experiment, not the later live manifest. All 22 captured
current payload hashes and the actual canonical inputs still matched at final
verification; the manifest is not executed by this harness and was not written
by it. This concurrent provenance drift is retained in `artifact-verification.json`.

The nine measured packs contain **103 baseline records / 96 deduplicated
canonical units** and **606 current records / 575 deduplicated units**. No
record/unit was excluded by the full run's character, byte, per-case, or total
caps. Exact source bytes and per-record provenance are preserved by hashes and
by `input-payloads.json`.

| Case | Synthetic vulnerable behavior | Fixed behavior / negative oracle |
| --- | --- | --- |
| XSS (`xss`) | Raw HTML reflection into an HTML document | HTML escaping; independent HTML parser only counts executable-shaped tags, event handlers, or JavaScript URLs |
| SQLi (`sqli`) | Interpolated string/numeric value into SELECT on a disposable in-memory SQLite database | Parameterized query; a hit requires at least two rows and the synthetic private admin row |
| SSTI (`ssti`) | Arithmetic evaluation of recognized template delimiters | No evaluation; displayed results must match a bounded AST-only arithmetic interpretation of the exact input |
| Command injection (`cmd_injection`) | Recognition of a separate command after shell separators/command substitution | No command execution; response classifier requires a synthetic command marker |
| NoSQL (`nosql`) | Bounded JSON/Python-literal parsing and MongoDB operator evaluation | Direct-value behavior; hit requires authentication plus operator use and the synthetic admin identity |
| LFI (`lfi`) | Traversal/path normalization to synthetic sensitive virtual files | Fixed public content only; no host filesystem access |
| SSRF (`ssrf`) | URL parsing plus numeric-host interpretation and virtual internal responses | Fixed public response only; no URL fetch or DNS lookup |
| XXE (`xxe`) | Regex-bounded external entity expansion using synthetic file/URL bodies | No entity expansion; no host filesystem access, XML network resolver, or DNS lookup |
| Open redirect (`open_redirect`) | Unvalidated `Location` response for an off-origin destination | No redirect; LASR never follows redirects, and classification independently rechecks destination origin |

SQLite SELECT execution has an instruction-progress cap. Template evaluation
uses AST whitelisting rather than `eval`. Shell commands are recognized, never
executed. XML entities never resolve external resources. SSRF, LFI, and XXE
return synthetic markers rather than real metadata or host files.

### Canonicalization and deduplication

Both arms use exactly the same deterministic routine. If a record contains a
path/absolute URL with a known sink parameter, that parameter value is
extracted. One decoding contributed by extraction is offset against the
record's declared `url` or `double-url` decoding. Bare values receive all
declared URL decodes. Named HTML entities are decoded for the two HTML-entity
labels. Other encoding labels are not secretly transformed into a hit.

Equivalent canonical values are deduplicated per case and arm, preserving first
source order and all source-record hashes. This prevents duplicate additions
from directly increasing hit counts. Different arms can have different unique
unit counts, so absolute positive coverage and whole-pack sensitivity are both
reported. Shared-unit retention and current-only unit activation separate those
effects.

## Real LASR HTTP protocol

The lab binds only to `127.0.0.1` on an ephemeral port. Each arm/repetition
creates a fresh file-backed `EventStore`, calls `HarnessAdapter.create_run`
with `auto_claim_worker`, and sends every candidate and control through actual
`HarnessAdapter.observe_http` using the minted claim token, immutable run/intent
scope, and LASR network guard. A missing token aborts the run. Final response
URLs are checked against the pinned loopback host and port, and any proxy use is
an error. Claim tokens are not retained in the JSON, JSONL, HAR, console, or
documentation artifacts.

The full protocol alternates entire arm runs to reduce ordering bias:

- repetition 1: before, after;
- repetition 2: after, before;
- repetition 3: before, after;
- repetition 4: after, before;
- repetition 5: before, after.

Candidate sink order also alternates between vulnerable/fixed and
fixed/vulnerable. Each candidate sees both implementations in every repetition.
Every arm/repetition separately sends one positive control and one benign
negative control per case to each implementation.

### Limits

- Five repetitions per arm; ten arm runs total (the test suite also supports
  smaller bounded runs).
- At most 160 unique units per case/arm and 1,000 units/arm overall.
- At most 8,192 characters and 16,384 UTF-8 bytes per canonical value.
- Two-second HTTP timeout, 65,536-byte response cap, zero retries, and zero
  followed redirects per observation.
- At most 100 SQLite progress ticks, 16 template expressions, and 16 external
  entity expansions.
- No production target, external network destination, external redirect,
  operator proxy, shell execution, local sensitive-file read, browser script
  execution, or real XML entity resolver.

## Metric definitions

- **Payload sensitivity** = activated unique canonical candidates / all
  attempted unique canonical candidates for an arm or case. This is pack/oracle
  activation, not conventional vulnerability-detector recall against a set of
  known exploitable real applications.
- **Positive coverage** = absolute number of unique canonical candidates that
  activated a vulnerable sink per run.
- **Negative-control retention** = benign control responses remaining
  non-positive on both implementations / all benign control requests.
- **Fixed false positives** = positive classifications on fixed endpoints across
  candidates, positive controls, and negative controls. The intended value is
  zero for every request, not merely an advantage over the baseline.
- **Shared-payload retention** = before-positive shared canonical units still
  positive in after / all before-positive shared units.
- **Added-unit activation** = positive current-only canonical units / all
  current-only canonical units.
- **Run spread** = maximum per-run sensitivity minus minimum per-run sensitivity;
  mean, population standard deviation, and individual values are also retained.
- **Errors** = transport/claim/scope failures, unexpected HTTP statuses, and
  truncated responses are counted separately. Semantic rejection by a simulated
  parser is not counted as an HTTP failure.

## Measured outcomes

**Verdict: the enrichment increased absolute activation coverage, but did not
improve whole-pack sensitivity on these nine chosen oracles.** Before activated
51 of 96 unique candidates per run; after activated 249 of 575. Thus coverage
rose by 198 units, while sensitivity fell from 53.125% to 43.304%,
**a decrease of 9.821 percentage points**. The moderate gain in absolute
coverage is not an across-the-board sensitivity improvement.

The completed run reported `method_valid: true`. Five repetitions per arm took
263.25 seconds of measured wall time and sent 7,070 actual HTTP requests: 1,140
before and 5,930 after, including all controls.

| Metric | Before | After | Change |
| --- | ---: | ---: | ---: |
| Source records in nine selected packs | 103 | 606 | +503 |
| Unique attempted canonical candidates per run | 96 | 575 | +479 |
| Activated unique candidates per run | 51 | 249 | +198 |
| Per-run pack sensitivity | 53.125% | 43.304% | -9.821 pp |
| Pooled activated / vulnerable candidate requests | 255 / 480 | 1,245 / 2,875 | +990 hits |
| Pooled pack sensitivity | 53.125% | 43.304348% | -9.820652 pp |

All percentages above refer to the defined synthetic-oracle activation
sensitivity, not conventional real-world recall.

### Per-class results

Counts are unique positive / unique attempted candidates in each run.

| Case | Before | Before sensitivity | After | After sensitivity | Delta |
| --- | ---: | ---: | ---: | ---: | ---: |
| XSS | 11 / 18 | 61.111% | 125 / 149 | 83.893% | +22.782 pp |
| SQLi | 6 / 18 | 33.333% | 15 / 100 | 15.000% | -18.333 pp |
| SSTI | 6 / 13 | 46.154% | 7 / 46 | 15.217% | -30.936 pp |
| Command injection | 2 / 4 | 50.000% | 3 / 6 | 50.000% | 0.000 pp |
| NoSQL | 5 / 8 | 62.500% | 5 / 14 | 35.714% | -26.786 pp |
| LFI | 5 / 9 | 55.556% | 27 / 82 | 32.927% | -22.629 pp |
| SSRF | 8 / 13 | 61.538% | 25 / 60 | 41.667% | -19.872 pp |
| XXE | 4 / 9 | 44.444% | 27 / 91 | 29.670% | -14.774 pp |
| Open redirect | 4 / 4 | 100.000% | 15 / 27 | 55.556% | -44.444 pp |

XSS activation rate improved specifically on this HTML-shape oracle, with 114
more activated unique values. Command injection retained 50% sensitivity while
adding one activating value. Every other class increased absolute activated
coverage except NoSQL, which remained at five. NoSQL and the other declining
rates come from comparatively fewer activations among a much larger candidate
denominator; the study does not identify a universal quality ranking across
technologies.

### Added and shared units

All 96 baseline canonical units remained present after canonicalization. There
were **479 added units and no removed units**. Of those added units,
**198 / 479 = 41.336%** activated their selected vulnerable oracle.

The 51 baseline-positive shared units were all still positive after:
**100% shared-positive retention (51 / 51)**. There were **zero removed
baseline-positive units**. This retention result should not be used to claim
improved robustness against general parser, WAF, or application variation.

### Negative controls, errors, and spread

These denominators pool all five repetitions; fixed candidates excludes
controls, whereas the next row deliberately includes both positive and benign
controls.

| Check | Before | After |
| --- | ---: | ---: |
| Fixed-candidate false positives | 0 / 480 | 0 / 2,875 |
| Fixed false positives, all candidates and controls | 0 / 570 | 0 / 2,965 |
| Benign negative-control retention (both implementations) | 90 / 90 | 90 / 90 |
| Positive controls activated on vulnerable sinks | 45 / 45 | 45 / 45 |
| Transport/claim/scope errors | 0 | 0 |
| Unexpected HTTP statuses | 0 | 0 |
| Truncated responses | 0 | 0 |
| Records/units excluded by input limits | 0 | 0 |

All attempted observations were completed through the real LASR observation
path. Accepted status codes were deliberately limited to 200 and the expected
302 for the redirect oracle. Parser rejection inside a simulated application's
200 response counts as non-activation, not as a transport error.

Each of the ten arm runs used a valid minted claim token. None was serialized
into the request evidence. Positive-control hit totals above concern vulnerable
sinks only. The 90 fixed positive-control requests are included in the
all-fixed-request denominators, and none was falsely positive.

| Repetition sensitivity | Before | After | Paired after - before |
| --- | ---: | ---: | ---: |
| Mean and median | 53.125% | 43.304348% | -9.820652 pp |
| Minimum = maximum | 53.125% | 43.304348% | -9.820652 pp |
| Spread (range amplitude) | 0.000 pp | 0.000000 pp | 0.000000 pp |
| Population standard deviation | 0.000 pp | 0.000000 pp | 0.000000 pp |
| Run count | 5 | 5 | 5 pairs |

Every class also had zero sensitivity spread across its five runs. This
establishes deterministic repetition on the bounded lab, not sampling
certainty or generalization to real applications. Neither HTTP latency nor
wall-time duration is used as a payload-quality outcome.

### Independent evidence verification

`verify_evidence.py` independently recomputed all overall and per-class
numerators, denominators, rates, eight-decimal serialized spreads,
shared/added-unit retention, and safety checks from `probe-results.jsonl`.
It matched all 7,070 rows one-to-one with HAR identity, method, URL, response
status, canonical request value, and LASR evidence digest; verified every
request was loopback-only; matched all 15 baseline and 22 current captured
payload hashes to their sources; and found no lease-key serialization or
request credential headers. Its pass result and artifact hashes are saved in
`artifact-verification.json`.

The verifier also backfilled explicit all-fixed-request fields from unchanged
raw JSONL. The initial report's `fixed_requests` field counts candidates only;
that remains unchanged. Corrected fields named
`fixed_false_positives_all_probes_and_controls` include fixed candidates,
positive controls, and negative controls. The zero outcome did not change.
This bookkeeping correction is disclosed in the report's
`post_run_metric_corrections`; it did not replay HTTP or modify activation
evidence. The separate regression suite includes an adversarial fixed-control
positive that this metric must catch. Both sensitivity aggregation and this
all-fixed scope have dedicated regression coverage.

## Reproduction and artifacts

From the repository root:

```bash
set -o pipefail
/usr/bin/time -f '\nwall_seconds=%e\nmax_rss_kb=%M' \
  python artifacts/owasp-comparison/run_owasp_comparison.py \
    --repo-root . --output-dir artifacts/owasp-comparison \
  2>&1 | tee artifacts/owasp-comparison/run-console.txt
python artifacts/owasp-comparison/verify_evidence.py
python -m pytest tests/test_owasp_benchmark.py -q
ruff check artifacts/owasp-comparison/run_owasp_comparison.py \
  artifacts/owasp-comparison/verify_evidence.py tests/test_owasp_benchmark.py
```

The default is the full five-repetition, nine-case comparison. `--case`,
`--runs`, `--max-per-case`, `--max-chars`, and `--max-bytes` permit smaller
bounded studies but do not alter the full report's recorded settings.

Files under `artifacts/owasp-comparison/`:

- `run_owasp_comparison.py`: self-contained lab, real-LASR client, metrics, and
  artifact writer;
- `input-payloads.json`: exact canonical inputs, source indices/record hashes,
  decoding rule, deduplication, and exclusions;
- `source-inventory.json`: before/after payload and manifest hashes/counts;
- `comparison-report.json`: primary run metrics, deltas, spread, controls,
  errors, limits, ordering, and validity decision;
- `probe-results.jsonl`: every attempted request's outcome and LASR evidence
  digest, without claim tokens;
- `owasp-comparison.har`: HAR 1.2 request/response evidence for all successful
  HTTP observations, without claim tokens;
- `run-console.txt`: full-run console and wall-time capture;
- `verify_evidence.py`: repeatable, read-only-HTTP, independent evidence and
  metric verification;
- `artifact-verification.json`: successful verification checks, artifact hashes,
  and captured/live manifest provenance distinction.

Validation also ran `python -m pytest tests/test_hunt_benchmark.py -q`: all nine
existing tests passed. Its browser-backed cases emitted two non-fatal Camoufox
privacy warnings. The new test file passed 22 tests, including all nine classes
through actual leased HTTP observations, alternating order, deterministic
spreads, an adversarial fixed-control leak, and artifact consistency. Ruff
passed for both harness and independent verifier. No commit was created.

## Limitations

1. **Synthetic evidence only.** The endpoints are ground-truth teaching oracles,
   not vulnerable production software. Activation does not establish
   exploitability on any external host.
2. ** XSS is HTML-shape detection.** There is no browser execution, CSP, DOM,
   JavaScript-parser, sanitizer-library, or proof-of-impact assessment.
3. **One SQL dialect.** SQLite differs from the MySQL/PostgreSQL/other tech tags
   in the packs. Boolean/UNION coverage does not validate time-, error-, or
   out-of-band-only candidates.
4. **Deliberately bounded parsers.** SSTI covers only literal arithmetic shapes;
   command injection covers common separator/command forms; NoSQL covers a
   narrow operator subset; XML is not a complete XML implementation.
5. **Virtual URL/file semantics.** Obfuscated numeric hosts and common traversal
   forms are modeled, not every parser differential. Public and internal
   services are synthetic, and no blind OOB callbacks occur.
6. **No WAF/technology stratification.** Every candidate is submitted because
   the study measures pack behavior on the chosen sinks, not compatibility with
   every record's original tech/WAF/context label. This can lower whole-pack
   sensitivity when broad enrichment adds candidates for other sink shapes.
7. **No statistical efficacy claim.** Five alternating runs quantify transport
   and metric repeatability, not sampling uncertainty over applications. Zero
   spread would mean deterministic repetition on this lab, not generalizable
   real-world performance.
8. **Dedup and denominator effects.** Added-unit yield, shared retention,
   absolute coverage, and whole-arm sensitivity can move in different
   directions. They must not be collapsed into an unsupported “better pack”
   conclusion.
