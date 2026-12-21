# SQL injection and ORM quick playbook

## Use when
Inputs reach filters, sort keys, search, reporting, exports, or ORM query
builders. Prioritize parameters that look structured (sort, order, where,
fields) and endpoints returning counts or errors.

## Quick probe ladder
1. Establish a true and false baseline with values that return stable counts.
2. Send a single quote, double quote, backslash, and comment marker in one
   parameter at a time. Compare status, body, and timing.
3. Boolean pair: send an always-true and always-false condition in the same
   syntax context. A consistent count or content difference is a signal.
4. Arithmetic pair: ask for an expression that changes the selected row or
   column without relying on comments. Confirm with a second value.
5. Error differential: use a minimal cast or subquery that is valid in the
   likely engine but fails on raw concatenation. Quote the exact error text.
6. Time differential: only after boolean or arithmetic signals, compare a
   two second delay against a matched benign delay over repeated samples.
7. For ORM and NoSQL shapes, test operator objects, regex, $where, JSON path
   fields, and sort parameter injection separately. Do not assume SQL syntax
   applies to a document store.

## ORM focus
- Raw fragments, order by strings, JSON field selectors, and dynamic table
  names are common gaps even when values are parameterized.
- Second-order injection: store a payload in a profile or label, then trigger
  a report or export that builds a query from the stored value.
- Stacked or multi-statement probes only where the driver allows them and
  scope permits observable effects.

## Verification
- Show baseline and probe responses with the exact payload.
- For boolean claims, repeat with a second independent payload and confirm
  the content difference matches the predicate.
- For time claims, record at least three samples per side and a control delay.
- For error claims, quote the engine error text from stored evidence.

## False positives
- WAF challenge page replaces the response and changes status.
- Search normalizes punctuation before the database sees it.
- Caching hides the probe response; use a unique benign prefix.
- ORM catches and logs errors but returns an empty result both times.

## Safety
- Prefer read-only predicates. Avoid heavy sleeps or cartesian queries until
  a boolean signal proves injection, then keep delays bounded.
