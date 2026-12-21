# P0-P5 WAF Resilience, Browser Handoff, Proxy Identity, Recon, Playbooks, Benchmark

Date: 2026-12-21
Status: Complete

## Goal

Make LASR materially stronger against modern WAF-protected targets while keeping
core LASR stdlib-only, optional browser/fingerprint extras honest, and every
target request inside scope, policy, approval, evidence, budget, and pacing
gates.

## Global Constraints

- Browser remains optional core; Camoufox stays the only real browser backend.
- `curl_cffi` stays an optional TLS impersonation backend.
- CAPTCHA solving is optional; browser challenge handoff is the required path
  for JS challenges and modern WAF clearance cookies.
- Fingerprint identity is coherent across TLS profile, User-Agent, locale,
  timezone, viewport, cookies, and proxy region when those fields are supplied.
- New bundled text is LASR-authored and contains no em dashes.
- Full suite command:
  `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy python3 -m pytest -q`

## P0: Per-host WAF resilience state machine

Module: `src/lasr/waf.py`

Interfaces:
- `WafResilience(store=None, run_id="", clock=time.monotonic, clearance_ttl_seconds=1800.0)`
- `observe(host, status, headers=None, signals=None, *, url="", now=None) -> dict`
- `record_clearance(host, cookie_items, vendor="") -> dict`
- `clearance_for(host, host_only=True) -> dict | None`
- `cookie_header_for(host) -> str`
- `state_for(host) -> dict`
- `invalidate(host, host_only=True, reason="") -> None`
- `stats() -> dict`
- `ladder_for(vendor) -> list[str]`

Ladder:
`detect -> reduce_rate -> tls_impersonate -> browser_handoff -> sync_cookie ->
replay_request -> cache_clearance -> rotate_proxy -> backoff -> operator_review`

Behavior:
- One state entry per normalized host.
- Block signals (`waf_blocking`, `waf_or_rate_limit`) increment attempt and move
  to the next ladder rung. Passive `waf_detected` records vendor without
  escalating.
- Clearance cookie detection recognizes vendor cookies (`cf_clearance`,
  `aws-waf-token`, `_abck`, `datadome`, `incap_ses_`, `visid_incap_`, etc.).
- Clearance cookies are cached per host with TTL and included on later replay
  requests to the same host.
- Success (2xx/3xx) without block clears consecutive block state while keeping
  cached clearance until TTL expiry.
- `rotate_proxy` rung notifies the proxy pool integration.
- Events: `waf.host_state`, `waf.clearance_cached`, `waf.clearance_expired`,
  `waf.action`.

Integration:
- `ToolExecutor` owns `waf: WafResilience`.
- `_http_request` calls `observe` on every response, attaches `_waf` metadata
  when relevant, injects cached clearance cookies, and emits events.
- Existing pacer backoff/pause remains active for WAF blocks.

Tests: `tests/test_waf_resilience.py`
- Ladder transition determinism per host and vendor.
- Clearance cookie caching, TTL expiry, invalidation.
- Clearance header injection without overriding explicit Cookie.
- Loopback integration: challenge 403, cached clearance replay succeeds, event
  and `_waf` evidence recorded.

## P1: Browser challenge handoff and cookie sync

Interfaces:
- `IdentityJar.import_cookies(identity_name, cookie_items, url=None)` and
  `IdentityJar.cookie_names(identity_name)`.
- `BrowserTool.identities: IdentityJar | None`, `BrowserTool.waf: WafResilience | None`.
- Backend optional method `cookies(page=None) -> list[dict]`.
- `CamoufoxBackend.cookies(page=None)` exports context cookies.
- New browser action `solve` with args `url`, optional `identity`,
  `wait_seconds`, `vendor`, `tab_id`.
- `solve` opens URL, waits bounded for clearance cookies via polling, syncs
  cookies into `IdentityJar` and `WafResilience`, returns cookie names (never
  values), evidence digest, and `cleared` boolean.

Auto handoff and replay:
- `_http_request` on a WAF challenge with `waf_handoff` not disabled and a
  configured browser invokes `browser.execute({"action": "solve", ...})`.
- If solve returns `cleared`, replay original request once with
  `_waf_replayed` marker through `self.execute` so gate/policy/budget apply.
- If browser is unavailable or solve fails, return original blocked response
  with `_waf` action metadata; no crash.

Tests: `tests/test_browser_challenge.py`
- Fake browser backend with cookies; `solve` syncs clearance cookies into jar
  and WAF cache, emits `browser.challenge_solved`.
- Subsequent HTTP request carries cookie; explicit Cookie header precedence.
- Browser unavailable returns `browser_unavailable` when solve is explicit.
- Automatic handoff replays once and stops on second block.

## P2: Proxy pool and coherent identity

Module: `src/lasr/proxy_pool.py`

Interfaces:
- `ProxyEndpoint(url, region="", label="", cooldown_seconds=60.0)`
- `ProxyPool.from_value(value, *, cooldown_seconds=60.0)` accepting list/map,
  comma-separated string, or env `LASR_PROXY_POOL`.
- `ProxyPool.select(identity="", host="", region="", now=None) -> ProxyEndpoint | None`
- `ProxyPool.rotate(identity="", host="", now=None) -> ProxyEndpoint | None`
- `ProxyPool.report_failure(proxy, now=None, reason="")`
- `ProxyPool.report_success(proxy, now=None)`
- `ProxyPool.snapshot() -> dict`
- Sticky mapping `(identity, host) -> proxy`; selection prefers healthy proxy
  matching region, deterministic ordering; rotation marks current proxy
  cooling and picks next healthy.

Identity coherence:
- Extend `Identity` with optional fingerprint fields: `tls_profile`,
  `user_agent`, `accept_language`, `locale`, `timezone`, `viewport`,
  `proxy_region`.
- `identity_fingerprint(identity, tls_profile="") -> dict` derives a coherent
  default profile (browser TLS profile -> matching UA and Accept-Language) and
  reports all fields. Explicit operator fields win.
- `IdentityJar.load` parses optional `fingerprint` object or top-level fields.
- HTTP request with identity or `tls_impersonate` applies coherent headers
  only when identity/profile requests it; records `_identity_fingerprint`.

Integration:
- `ToolExecutor.proxy_pool` and `HuntConfig.proxy_pool`, `HuntConfig.proxy_file`;
  CLI `--proxy-pool` and `--proxy-file`.
- `_http_request` selects proxy for identity and host, uses it for urllib and
  curl_cffi; reports success/failure; WAF `rotate_proxy` action rotates the
  sticky proxy for that identity/host and emits event.
- Browser receives proxy pool region only when configured through existing
  proxy URL path; browser region recording is explicit in fingerprint metadata.

Tests: `tests/test_proxy_pool_identity.py`
- Deterministic sticky selection, region preference, failure cooldown, rotation.
- Identity config parsing and coherent UA/TLS/locale mapping.
- HTTP loopback through simple local forward proxy (or monkeypatched opener)
  uses selected proxy and records `_proxy` metadata; rotation changes selection.
- No-proxy behavior unchanged.

## P3: Deterministic recon into SurfaceGraph

Module: `src/lasr/surface.py`

Interfaces:
- `SurfaceGraph` with `add_host`, `add_endpoint(method, host, path, params=(), source="")`,
  `merge_inventory(inventory)`, `to_dict()`, `endpoint_rows()`, deterministic sort.
- Parsers returning normalized inventory dicts:
  - `parse_robots(base_url, text)`
  - `parse_sitemap(base_url, text)`
  - `parse_openapi(base_url, spec_or_text)`
  - `parse_graphql_introspection(base_url, data)`
  - `parse_js(base_url, text)`
  - `detect_document(url, content_type, body) -> str`
  - `parse_response(url, status, headers, body) -> dict`
- `project_surface(store, run_id) -> SurfaceGraph` replays `surface.inventory` events.
- `recon_probe_targets(base_url) -> list[dict]` deterministic bounded set:
  robots.txt, sitemap.xml, openapi.json, swagger.json,
  .well-known/openapi.json, graphql introspection POST.

Integration:
- `_http_request` automatically parses recognized responses and appends
  `surface.inventory` events with normalized endpoint counts and items.
- New tool `recon_surface` fetches bounded probe targets through inner
  `http_request` calls, merges parsed results, records `surface.inventory` and
  returns `SurfaceGraph` summary.
- `coverage.analyze_hunt` ingests `surface.inventory` endpoints into the asset
  graph so coverage/frontier see discovered endpoints.
- Gate treats `recon_surface` as URL-bearing and checks scope/pause; inner
  requests still pass the full gate and policy.

Tests: `tests/test_surface_recon.py`
- Robots, sitemap, OpenAPI JSON, GraphQL introspection, and JS parsers are
  deterministic and deduplicated.
- Auto-ingest on HTTP responses produces one canonical inventory.
- `recon_surface` tool against loopback lab discovers endpoints under scope and
  records events; out-of-scope and policy denials respected.
- Coverage sees surfaced endpoints.

## P4: Executable playbooks and attack-chain graph

Module: `src/lasr/playbooks.py`

Interfaces:
- `PlaybookStep(step_id, tool, args_template, stop_if=None)`
- `Playbook(name, title, vuln_class, description, preconditions, steps, finding_hint)`
- `builtin_playbooks() -> dict[str, Playbook]`
- Builtins LASR-authored: `auth-baseline`, `access-control-compare`,
  `injection-differential`, `xss-reflection`, `ssrf-callback`,
  `misconfig-headers`.
- `PlaybookRunner(tools, store, run_id).run(playbook, *, url, identity="", params=None, dry_run=False) -> dict`
  resolves `{{url}}`, `{{identity}}`, `{{marker}}`, `{{prev.status}}`,
  `{{prev.evidence_sha256}}` templates, stops on configured stop conditions,
  records `playbook.started`, `playbook.step`, `playbook.completed`.
- Attack chain graph:
  - `derive_attack_chains(store, run_id="") -> dict` reads findings, facts,
    surface inventory, playbook results; builds nodes and edges for shared
    host/endpoint overlaps and escalation class ordering
    (`info_disclosure`, `recon`, `misconfig`, `auth`, `access_control`,
    `injection`, `xss`, `ssrf`, `business_logic`, `other`), returns
    `nodes`, `edges`, `chains`, `count`.
  - `AttackChainGraph` projection class with `summary`.

Tools:
- `list_playbooks` (read-only)
- `run_playbook` (executes steps via inner `self.execute` so gates apply)
- `attack_chain` (read-only derived chain graph)

Tests: `tests/test_playbooks_chains.py`
- Builtins validate template resolution and deterministic ordering.
- `run_playbook` executes loopback steps, stops on condition, records events,
  and dry_run makes no network calls.
- Gate scope denial/policy count applies to inner HTTP steps.
- Attack chains derived from findings/facts/surface with deterministic ordering
  and escalation edges; tool returns summary.

## P5: Local WAF and pentest benchmark

Module: `src/lasr/waf_benchmark.py` (schema version 2)

Interfaces:
- `LocalWafLab` loopback server with routes:
  `/`, `/docs`, `/app.js`, `/ok`, `/robots.txt`, `/sitemap.xml`,
  `/openapi.json`, `/swagger.json`, `/graphql`, `/reflect`, `/challenge`
  (inline-JS `cf_clearance` challenge), `/set-clearance`, `/blocked`,
  `/always-blocked`, `/api/items/limited` (one-shot 429 with `Retry-After`),
  `/api/items/<id>`, `/api/headers`, `/api/search`, `/api/v2/health`,
  `/api/v2/orders`, `/api/legacy/users`, `/oob`; optional TLS mode with
  caller-supplied certificate/key.
- `run_waf_benchmark(seed=1234) -> dict` executes six loopback scenarios
  through real LASR runtime paths, returning `schema_version`, `label`,
  `seed`, `score`, `passed`, `scenarios`, `limitations`:
  1. `waf_state_recovery`: real Camoufox through `BrowserTool` solves the
     inline-JS challenge, syncs clearance cookies into identity and WAF
     caches, automatically replays to 200, keeps evidence values redacted,
     and stops after a second blocked handoff.
  2. `waf_ladder_full`: real HTTP blocks traverse the full fallback ladder
     through `operator_review`; stale clearance invalidation and real TTL
     expiry are verified with a measured wall-clock wait and cookie absence.
  3. `rate_limit_backoff`: real `HostPacer` sleep honors `Retry-After`
     against a loopback 429 and measures actual wall-clock delay.
  4. `recon_surface`: `recon_surface` against a multi-document fixture
     (HTML, JS, robots, sitemap, OpenAPI, Swagger, GraphQL, forms, links)
     checks precision/recall, sources, and parsed parameter integrity.
  5. `playbook_suite`: all six builtin playbooks run against loopback
     routes, including stop condition, identity diff, OOB token issue, and
     deterministic attack-chain relations/summary.
  6. `proxy_tls_identity`: real HTTPS `curl_cffi` traffic via two loopback
     `RecordingProxy` servers with self-signed lab cert verifies TLS,
     per-identity header/fingerprint coherence, proxy sticky selection, and
     proxy rotation on the WAF `rotate_proxy` rung.
- `probe_live_waf(url, timeout=30.0, use_browser=True)` performs an optional
  live-target probe (passive/blocking signals and optional browser handoff).

CLI:
- `lasr waf-bench [--json]` prints the deterministic local benchmark summary.
- `lasr waf-live --url URL [--timeout N] [--no-browser] [--json]` probes one
  live URL.

Tests: `tests/test_waf_benchmark.py`
- Benchmark deterministic, schema stable, all six scenarios pass.
- WAF lab enforces inline-JS challenge, clearance cookie, rate limit, and
  playbook/recon routes.
- Live probe and CLI `waf-bench` / `waf-live` JSON outputs.
- Limitations explicitly state loopback scope, real Camoufox vs vendor
  challenge, real wall-clock pacing, fixture-only recon, fixed playbooks,
  and loopback proxy/TLS rather than residential egress.

## Verification Plan

1. Run targeted tests after each slice:
   - `pytest -q tests/test_waf_resilience.py`
   - `pytest -q tests/test_browser_challenge.py`
   - `pytest -q tests/test_proxy_pool_identity.py`
   - `pytest -q tests/test_surface_recon.py`
   - `pytest -q tests/test_playbooks_chains.py`
   - `pytest -q tests/test_waf_benchmark.py`
2. Full suite with proxy env unset.
3. `python3 -m ruff check src tests`
4. `python3 -m mypy`
5. Smoke `lasr waf-bench --json` and `lasr waf-live --url ... --no-browser --json`.

## Verification Results

Verified 2026-12-21 (de-synthetic P5 revision):

- `pytest -q tests/test_waf_benchmark.py`: 8 passed.
- Full suite with proxy env unset: passed (exit 0).
- `python3 -m ruff check src tests`: all checks passed.
- `python3 -m mypy`: no issues found in 91 source files.
- `lasr waf-bench --json`: deterministic identical JSON, schema version 2,
  score 1.0, all six real-runtime scenarios pass with explicit limitations.
- `lasr waf-live --url <loopback>/ok --no-browser --json`: status 200,
  passive Cloudflare detection reported (`waf_vendor: cloudflare`),
  `browser_used: false`.
