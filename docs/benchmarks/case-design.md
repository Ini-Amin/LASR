# OWASP SQLi case design — current-source re-review

## Scope and explicit correction

This is a **read-only design**, based on directly re-reading the **current** local
`/tmp/benchmark-java` Java files and `expectedresults-1.2.csv`. No benchmark code was
executed, no target was contacted, and no exploit or actual database effect was observed.
Do not infer a clean Git revision from this document: the fidelity requirement is the
current source text, not the prior implementation assumption.

**Correction to the earlier draft:** it described an unsupported alternate implementation.
In particular, 00026 was wrongly called cookie/JSESSIONID-based; it is a `getParameter`
case. The prior claims of `userdata`, `username LIKE`, `foo=keepalive`, JSON input,
`vector`/`vector[]`, `ThingFactory` in the six positives, and `DatabaseHelper.output` were
not justified by the current files. The old safe-case explanations also wrongly assigned a
constant-returning `Thing1` to 00430 and float conversion to 02732. Those mappings and
runtime expectations are retracted. The map below is the replacement; no old request
recipe survives by implication.

All six positives below directly have `sqli,true,89` in the current CSV. All six rejected
safe candidates have `sqli,false,89`. These are label facts and source traces, **not
executed behavioral validation**. Do not imply that any generic payload must work.

## Positive case map (six admitted for later empirical verification)

Every selected case concatenates a request-derived string into the quoted **PASSWORD**
operand of a `USERS` query. The username is fixed to `foo`, either literally or by binding
only that username placeholder. None of the six is `userdata`-based. A literal newline in
a response below is HTML, not a request-payload requirement.

| ID and exact `@WebServlet` route | Exact HTTP input getter and request placement | Exact SQL and output path from current source |
|---|---|---|
| **00026**, `/sqli-00/BenchmarkTest00026` | `:33-40`: GET forwards to POST. `:44-45`: `request.getParameter("BenchmarkTest00026")`; missing becomes empty. Use a query parameter for GET or form component for POST named exactly **`BenchmarkTest00026`**, with ordinary once-only container decoding. No application cookie or Jackson step. | `:47`: `SELECT  * from USERS where USERNAME='foo' and PASSWORD='` + `param` + `'`. `:49-61`: `DatabaseHelper.JDBCtemplate.queryForRowSet(sql)`, then `results.next()` and HTML-encoded `results.getString("USERNAME")`. |
| **00512**, `/sqli-01/BenchmarkTest00512` | `:33-40`: GET forwards to POST. `:43-48`: `request.getParameterMap()`, then `map.get("BenchmarkTest00512")`, first value; missing map/name becomes empty. Send exactly **`BenchmarkTest00512`**, not a `foo` compatibility field. | `:50-52`: `bar=param`; `SELECT * from USERS where USERNAME='foo' and PASSWORD='` + `bar` + `'`. `:55-58`: `getSqlStatement()`, `statement.execute(sql)`, then **`DatabaseHelper.printResults(statement, sql, response)`**. Its statement overload at helper `:195-236` obtains `statement.getResultSet()` and emits HTML-escaped row columns. |
| **00845**, `/sqli-01/BenchmarkTest00845` | `:33-40`: GET forwards to POST, but use **GET**. `:43-68`: direct `request.getQueryString()` parsing for exact **`BenchmarkTest00845=`**, trim at `&`, then `URLDecoder.decode(param,"UTF-8")`. Make it the sole query component, or otherwise encode delimiters correctly: `...?BenchmarkTest00845=<once-percent-encoded-value>`. This is not a header case. | `:72-77`: false constant condition returns `param`; `SELECT  * from USERS where USERNAME='foo' and PASSWORD='` + `bar` + `'`. `:79-91`: `queryForRowSet(sql)` and HTML-encoded `USERNAME` rows. |
| **01008**, `/sqli-02/BenchmarkTest01008` | Use **POST**. `:54-63`: search `request.getCookies()` for exact **`BenchmarkTest01008`** and explicitly `URLDecoder.decode(theCookie.getValue(),"UTF-8")`; absent means `noCookieValueSupplied`. `:96-104` inner `Test` returns the input unchanged. No JSESSIONID prerequisite, `foo`, JSON body or separate jar is present. GET `:33-47` provisions benign cookie `bar` and includes the HTML form; it does not execute this POST SQL. | `:66-68`: `bar` is unchanged; `SELECT  * from USERS where USERNAME='foo' and PASSWORD='` + `bar` + `'`. `:70-82`: `queryForRowSet(sql)` and HTML-encoded `USERNAME` rows. |
| **01094**, `/sqli-02/BenchmarkTest01094` | `:33-40`: GET forwards to POST. `:43-49`: first `request.getHeader("BenchmarkTest01094")`, empty if missing, then `URLDecoder.decode`. Send exact header **`BenchmarkTest01094`**. Do not use `vector` as its name. Inner `Test` at `:67-75` returns input unchanged. | `:51-53`: `SELECT * from USERS where USERNAME='foo' and PASSWORD='` + `bar` + `'`. `:56-59`: `getSqlStatement()`, `statement.execute(sql, new String[] {"username","password"})`, then **`printResults(statement,...)`**, helper `:195-236`. |
| **01211**, `/sqli-02/BenchmarkTest01211` | `:33-40`: GET forwards to POST. `:43-51`: `request.getHeaders("BenchmarkTest01211")`, first element only, then `URLDecoder.decode`. Exact header is **`BenchmarkTest01211`**; neither `vector[]` nor `foo` is part of the current source. Inner `Test` at `:76-84` returns input unchanged. | `:55`: `SELECT * from USERS where USERNAME=? and PASSWORD='` + `bar` + `'`. `:58-68`: `getSqlConnection()`, `connection.prepareStatement(...)`, **`setString(1,"foo")` only**, `statement.execute()` and **`printResults(statement,...)`**. Binding the fixed username does **not** parameterize the tainted password; this remains a positive candidate, not a safe control. |

For query/form values use the actual servlet parameter decoding once. For 00845, 01008,
01094 and 01211, the application itself calls `URLDecoder.decode`, so percent-encode the
raw payload value once for its exact query/cookie/header placement. Header/cookie syntax
or size limits can make an individual value `inconclusive`; never silently substitute a
raw-header variant or a different parameter name to manufacture a hit. For 00026 and
00512, input is ordinary container-decoded parameter data: apply form/query encoding once,
not an extra application `URLDecoder` pass.

Row evidence must match the specific implementation:

* 00026/00845/01008 return only the HTML-escaped `USERNAME` from a `SqlRowSet`.
* 00512/01094/01211 call the `Statement` overload of `printResults`, which walks all
  columns returned by its `ResultSet`; do not substitute a speculative `output` helper.
* A benign absent password token should produce no matching `foo` row, subject to the
  actual seeded database. First verify the seeded `USERS` contents and schema. Do not
  assume a row count from the application source alone.
* The SQL-operation oracle must observe the query at its actual execution boundary:
  `queryForRowSet` or JDBC `execute`, including prepared SQL plus parameter bindings.
  Capturing a planned string is not enough. Expected source behavior is not proof of a
  runtime effect.

## Rejected safe cases (six reviewed, zero admitted)

These remain **weak or dead-operand controls**, not an admitted negative suite. Each
source explains its safe label by constant selection/substitution, but does not provide a
retained request operand with parameterized or validated evaluation. “Safe-labelled”
below is exact CSV ground truth and abbreviated source-level reasoning, not a successful
runtime bypass test.

| ID, route and actual current input | Current source reason labelled safe; why rejected |
|---|---|
| **00331**, `/sqli-00/BenchmarkTest00331` | `:43-51` reads first **`BenchmarkTest00331` header**, then URL-decodes it. `:53-59` stores `param` in map key `keyB-59781` and immediately overwrites `bar` from constant key `keyA-59781` (`a_Value`). `:61-69` concatenates only that constant into PASSWORD, binds only fixed username, then `printResults(statement,...)`. Rejected: dead request operand, not a security boundary around retained flow. GET forwards to POST. |
| **00344**, `/sqli-00/BenchmarkTest00344` | `:43-51` reads first **`BenchmarkTest00344` header** and URL-decodes it. `:55-60` chooses constant `This_should_always_happen` when `(7*42)-86>200`, a statically true condition; else uses `param`. `:60-66` concatenates `bar` into `USERNAME='foo' and PASSWORD='...'`, calls `statement.executeQuery(sql)` then **`printResults(rs,...)`**. Rejected: constant dead-flow; no `SeparateClassRequest`. |
| **00430**, `/sqli-00/BenchmarkTest00430` | `:43-44` reads **`BenchmarkTest00430` parameter**, defaulting empty. `:48-53` chooses constant `This_should_always_happen` when `(7*18)+106>200`, statically true. `:53-66` makes only that constant the password operand, binds fixed username, executes prepared SQL and `printResults(statement,...)`. Rejected: discarded request value. No `ThingFactory` participates; the previous `Thing1`/`Thing2` conflict claim was wrong. |
| **01303**, `/sqli-02/BenchmarkTest01303` | `:43-44` reads **`BenchmarkTest01303` parameter**, defaulting empty. Inner `Test` at `:70-79` makes `[safe,param,moresafe]`, removes element zero, then selects index one, constant **`moresafe`**. `:48-57` uses that constant in PASSWORD, binds only username, and emits via `printResults(statement,...)`. Rejected: request-derived list entry is discarded; not parameterized retained flow. |
| **02732**, `/sqli-06/BenchmarkTest02732` | `:43-47` calls `SeparateClassRequest.getTheValue("BenchmarkTest02732")`; helper `:51-54` returns constant **`bar`** rather than reading a request. `:47-49` passes it unchanged into quoted PASSWORD. `:51-73` actually uses `JDBCtemplate.query` with a `RowMapper<String>` and loops over all mapped usernames, HTML-escaping and printing each. Rejected: no real request operand and **no float conversion**, contrary to the retracted earlier description. |
| **00107**, `/sqli-00/BenchmarkTest00107` | POST `:54-64` reads **`BenchmarkTest00107` cookie**, URL-decoding it; GET `:33-47` provisions a benign `bar` cookie. Although several request-derived temporaries follow, `:86-87` sets `g18521="barbarians_at_the_gate"` and passes **that constant** to `ThingFactory.createThing().doSomething(g18521)`. `:89-95` concatenates the constant-derived result into PASSWORD and calls `statement.execute(sql,RETURN_GENERATED_KEYS)` followed by `printResults(statement,...)`. Rejected: actual SQL argument has no surviving request operand. |

`thing.properties:1` currently is `thing=Thing2`. Current `Thing1.java:22-27` returns its
input unchanged; current `Thing2.java:22-27` returns a `StringBuilder` copy (empty for
null). `ThingFactory.java:31-50` loads that property, defaults to Thing2 if the resource
is missing and Thing1 on construction failure. For 00107's non-null constant argument,
none of these paths preserves attacker-controlled request data. There is **no supported
Thing2-flips-this-negative-to-injectable claim** for that route.

**Decision on the negative half:** all six remain rejected for this experiment. This is
not a universal claim that no other official safe case could qualify. No validated
parameterized/allowlisted request-operand control was established by this re-review, so a
balanced six-positive/six-safe suite is not proven. Do not count excluded cases as TNs or
convert connector/SQL errors into safe outcomes.

## Effect oracle and bounded execution contract

For each admitted positive, retain raw card ID/value, exact connector and parameter name,
encoded wire form, decoded value, route, final executed SQL, bindings, response bytes/hash,
result rows and their source, SQL/transport errors, seed/schema identity and verdict.

Compare a unique absent benign password, a deliberately false injected predicate and one
frozen boolean candidate per attempt. For this source shape, a candidate false-control
value is `chr(39) + " AND 1=2 -- -"`. The separately defined true probe is exactly
**O1** from the A/B table below, `' OR 1=1 --`, without silently adding or deleting
characters. Its runtime acceptance is not presumed. Transport it through that case's encoding,
and confirm the resulting SQL at its `PASSWORD` boundary before interpreting output. A
malformed or rejected false control does not exercise the intended predicate.

A **confirmed exploit** requires all of:

1. The intended endpoint reached and the stated input getter supplied its actual value.
2. The final `USERS`/PASSWORD SQL was executed; its parse/captured AST proves the request
   quote closed the literal and the intended extra predicate evaluated, rather than a
   reflected string or prepared constant placeholder being mistaken for injection.
3. The application returned DB-derived rows explained by the observed result set, with a
   controlled true-vs-false/no-hit expansion under the same seeded state. Count distinct
   returned rows/usernames according to the helper's actual output, with bounded raw
   evidence. A greater byte length alone is not enough.
4. The false and benign replay controls, checked under the same instrumentation, do not
   expose the injected effect. Results cannot be carried across connectors, methods,
   source revisions or decoder paths.

HTTP 200, `Your results are`, reflected SQL/payload text, WAF text, a substring, a generic
500, failure to instantiate a connector, or latency alone does not establish an effect.
Return `not_run`, `invalid_request`, `inconclusive`, `sql_error`, `no_effect` or
`confirmed_exploit`; preserve failed/error observations separately. A successful source
mapping is not `confirmed_exploit`; no route has runtime proof from this document alone.
Use disposable local state and read-only probes only; no updates, UNION, time/OOB or
stacked execution belongs in this experiment.

## A/B selection: `648ec81` versus current pack

The A/B design is a bounded payload-selection comparison, not permission to spray 922
cards into a generic sink or infer source behavior from card text. Direct raw-file
verification of the old inputs was performed using commit
**`648ec81bd312207a023cb635eeed7f11efd7c65a`**. Its SQLi file
requires JSON parsing with `strict=False` because a z/OS card contains embedded control
newlines. Parse complete JSON objects; never infer membership line by line.

The frozen probe values are below. Every O/N value was verified as a raw SQLi
`generic`/`none` card; B1 is an independently added benign control, not a pack card.

| ID | Exact value | Raw pack membership (no derived membership claim) |
|---|---|---|
| B1 | empty string | **Added benign baseline**, not a claimed old/current exploit card. |
| O1 | `' OR 1=1 --` | Present in old **and current** payloads. |
| O2 | `' OR '1'='1' -- -` | Present in old **and current** payloads. |
| N1 | `' OR 1=1--` | Current only; absent by exact value from the old 18 SQLi cards. |
| N2 | `' OR '1'='1'--` | Current only; old-absent by exact value. |
| N3 | `' OR '1'='1` | Current only; old-absent by exact value. |
| N4 | `%' OR '1'='1' --` | Current only; old-absent. Here `%` is literal input, not a decoding instruction. |
| N5 | `%' OR 1=1; --` | Current only; old-absent. A semicolon does not authorize a stacked write or imply success. |

Old values O1/O2 were verified against `git show
648ec81:src/lasr/data/packs/payloads/sqli.json`; all O/N values were verified against
current `src/lasr/data/packs/payloads/sqli.json`. O1/O2 overlap across the old/current
arms, matching by exact value; de-duplicate any repeated values before an attempt cap. Do not use the old backslash-escaped card as a benign negative.

For both arms, independently use B1 first, then apply a frozen case/interleaving order.
Send each value **only through the current exact case connector** (for example,
`BenchmarkTest00845=<once-percent-encoded-N1>` on 00845; **not** a header or generic sink).
Long-header/raw-cookie exclusions are `inconclusive`, not card successes. Source failures
are preserved by exact case/card, not replaced with payload mutations.

Compare arms on the same six-case denominator with the same maximum attempt budget and
encoder/instrumentation version. Stop an `(arm,case)` after its first **confirmed exploit**;
do not stop on substring/500. Record actual attempts, packets, eligible/deduped cards,
first-effect ordinal, time, SQL reached, no-effect, invalid, error and `inconclusive`, plus
which cases/cards were never attempted after stopping. Separately run each arm's complete
small eligibility list to distinguish selection coverage from first-stop cost. Any
old-exhaustion/new-first-stop comparison is explicitly asymmetric operational cost, not a
like-for-like coverage metric. Do not execute remaining corpora or derive performance by
pretending new card counts equal exploits found.

## Scoring interpretation

For an actually evaluated candidate subset `S`, let `detected` mean only
`confirmed_exploit` for official truth positives. Then count TP/FN on the `sqli,true,89`
cases; only an admitted, runtime-validated negative can yield TN/FP. Report
`TPR=TP/(TP+FN)`, `TNR=TN/(TN+FP)`, `FPR=FP/(TN+FP)` and
`Precision=TP/(TP+FP)` with denominator identities. Undefined denominators are `N/A`, not
free successes. Preserve the evaluated subset, excluded/inconclusive runs and ground-truth
ID/category; do not generalize it to the official suite.

The present design is **six source-qualified positive candidates plus zero admitted safe
controls**: potential TPs are bounded by the six candidate IDs, potential TNs by zero.
TN, TNR and balanced IAS are unavailable until independently supported safe cases exist.
Any positives-only precision/F1 must be explicitly labeled positives-only, not a
population or balanced-suite estimate. No execution outcome is claimed here.
`reachable:false` is a runner-only
reachability fact, never an unsupported substitute for an executed negative.
