# Source-Assisted Whitebox & Patch-Diff Audit Playbook

## Target Surface
Open-source targets, SDKs, self-hosted deployments, or engagements where source
code is mounted via `--code-repo` / `codegraph` alongside a live target.

## Inputs
- Local repository path (scanned with `honeyguard` first), `codegraph` symbol
  index, and optional live target instance for runtime proof.

## Test Order
1. **Entry-Point & Middleware Differential Audit:**
   - Enumerate all HTTP/RPC/GraphQL/CLI entry points and map which auth,
     tenant, CSRF, and rate-limit middleware wraps each route.
   - Flag outliers: routes missing an auth decorator, wildcard routes shadowed
     by permissive middleware, or legacy/v1/beta sibling endpoints lacking checks
     added to v2.
2. **Source-to-Sink Dataflow Tracing:**
   - Trace untrusted input from route params, headers, multipart fields, JSON,
     and webhooks into high-risk sinks: SQL/ORM raw queries, template engines,
     command/subprocess exec, file path joins, XML/YAML/pickle deserializers,
     outbound HTTP clients, and dynamic redirects.
   - Verify whether sanitizers/validators execute on the exact canonical form
     consumed by the sink (TOCTOU, double-decode, Unicode normalization, symlink
     dereference).
3. **Parser & Boundary Differentials:**
   - Compare how the reverse proxy/gateway, framework router, auth middleware,
     and business handler parse paths, hosts, headers, multipart boundaries,
     duplicate JSON keys, and URL schemes.
4. **Patch-Diff & Regression Hunting:**
   - Inspect recent security commits/advisories in git history (`git log`) to
     identify the exact bug pattern fixed, then search the entire codebase for
     unpatched sibling handlers, alternate code paths, or bypasses of narrow
     blocklists/regex fixes.

## Verification Proof
- Cite exact `file:line` root cause AND prove reachability + real impact with a
  minimal live or hermetic reproduction harness (plus negative control showing
  the safe path rejects invalid input).

## False Positives to Eliminate
- Dead/unreachable helper functions, test-only harnesses, or sinks gated by
  compile-time/trusted config values that an attacker cannot influence.

## Safety Limits
- Always run `lasr honeyguard` before indexing or executing anything inside an
  untrusted repository.
