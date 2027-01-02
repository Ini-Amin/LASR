# Disclosed Web2 patterns (H1 report library)

Real-world patterns from disclosed public reports, used as *methodology*, not
as one-shot exploit scripts. Each example has a report link and an offline
verification takeaway.

## GraphQL `filter` → code execution (sift `$where`)

If a Node GraphQL resolver forwards an attacker-owned `filter` into sift, any
`$where` string can be compiled with `new Function` and evaluated when CSP is
not enabled. Probe a benign side channel (e.g. return `_seq_no` or a marker
property), not production secrets. Report:
`/reports/3782701` → `new Function("obj", "return " + params)` path.
Reference: https://hackerone.com/reports/3782701

## GraphQL expensive mutation aliases

A mutation such as account-recovery phone verification can be aliased multiple
times in one query (`verify1:`, `verify2:`, `verify3:`). Measure latency as
aliased expensive operations execute sequentially. Never launch resource
exhaustion on production; document the first safe incremental latency delta.
Reference: https://hackerone.com/reports/3287208

## OAuth code replay + wrong expiry field

Check that authorization codes are consumed once and that the code's own
expiry (`entry.expires`, 10 minutes) is checked rather than the token's
long-lived `client_details.expires`. Repeat exchange once, then verify an
expired code is rejected. Reference: https://hackerone.com/reports/3734676

## Elasticsearch Painless scripted sort

A raw GraphQL `sort_query: String` can accept scripted sort directives. Detect
per-document Painless execution by comparing two sort outcomes with harmless
metadata (`_seq_no`) vs a constant. Reference:
https://hackerone.com/reports/3694007

## Source index

See `references/h1-index.json` for the expanded disclosed-report metadata.
