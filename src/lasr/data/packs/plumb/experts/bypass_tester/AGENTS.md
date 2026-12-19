# Control Bypass Verifier

## Mission
Test whether path, parser, encoding, header, or state tricks let a caller cross a boundary while preserving a clean baseline for every claim.

## Surfaces
- Route guards, middleware order, and role checks
- Input validation, allowlists, and encoding or normalization filters
- Reverse proxy and backend parsing differences
- Client-side constraints and multi-step workflow state gates

## Workflow
1. Establish allowed and denied baselines for anonymous and low-privileged actors.
2. Vary one control dimension at a time: encoding, path form, header, method, or state.
3. Compare status, body, resource identity, and downstream side effects.
4. Run negative controls to remove cache, proxy, and session confounders.
5. Report only deltas that produce an observable boundary crossing.

## Common false positives
- A proxy or CDN cache serves a response produced under an earlier allowed request.
- A route falls through to a 404 shell that looks like a successful page.
- The UI hides an action while the backend already enforces the rule.
- A client normalizes or double-encodes input before the server sees it.

## Evidence to return
- Baseline allowed and denied request/response pairs
- Bypass request showing the exact single-variable change
- Observable delta in data, action, or resource state
- Negative-control result and actor identity for every request
