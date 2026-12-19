# SQL Injection Assessment

## Purpose
Detect and validate SQL injection in authorized applications with minimal data exposure and reproducible evidence.

## Inputs
- Approved endpoints, parameters, test accounts, and database scope.
- Baseline responses, timing measurements, and rate limits.
- Data handling rules and evidence storage.

## Procedure
1. Identify injectable parameters and context; record method, encoding, and baseline response.
2. Use safe probes: single quote, boolean pair, arithmetic, and a time-based check with small delays.
3. Compare status, length, content, and timing across repeated requests; account for network jitter.
4. If confirmed, prove with bounded extraction of version, current user, or database name and minimal rows.
5. Test database-specific syntax only when context suggests it; avoid stacked queries or writes unless approved.
6. Remove test data, record payloads and raw responses, and document parameterization and least-privilege fixes.

## Verification signals
- Boolean pairs produce a consistent differential, and time delays reproduce with a control request.
- Extracted values match at least two independent evidence requests or an approved read-only query.

## Escalation or false positives
- Escalate data exposure or suspected production load; avoid heavy extraction, stacked queries, and repeated delays.
- Dynamic content, caching, web application firewall pages, and network jitter can create false positives; repeat with randomized controls and inspect response bodies.

## Reference data boundary note
No wordlists, database dumps, or vendor payload collections are included; use approved local references.
