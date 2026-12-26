# LASR Audit — Patch Summary

Branch: `security-audit-fixes` in `/tmp/opencode/LASR` (base `7fc7e22`).
43 files changed across `src/lasr/` and 3 test files updated where old assertions encoded the vulnerable behavior (`test_harness.py`, `test_raw_capture.py`, `test_wave12_regression.py`).

## Critical fixed

| ID | Fix |
|---|---|
| SCAN-1 | `git_adapter._git` disables repo-local command-running config (`-c core.fsmonitor=false`, `-c core.hooksPath=/dev/null`) and isolates global/system git env. PoC no longer creates marker. |
| WEB-1 | `dashboard._reject` closes HTTP/1.1 connection and emits `Connection: close` on all early rejections (`_check_origin`, `_read_json`, DELETE with body). Smuggling PoC fails. |

## High fixed (by area)

| IDs | Fix |
|---|---|
| CODE-1/2/3/4/5/7/8 | `codemode_child`: strict `type(name) is str` in `safe_import` + resolved module check; `BANNED_NAMES` adds `__builtins__`, `setattr`, site printers; `BANNED_ATTRIBUTE_NAMES` adds frame attrs, private attrs blocked. `tools_codemode`: deadline-aware stdin writes, scan `error`/`result_error`, honor `max_output_bytes`, UTF-8 replace and dict frame validation. |
| GATE-1..7, GATE-9..12 / TOOLS-1..9,11,12,15,17,19,20 | `gate.py`: reject CR/LF and curl `@file` headers; prepend curl `-q` / wget `--no-config`; block `--follow`, `--request-target`, `--netrc-optional`, `-n`, wget proxy flags; reject process substitution and `/dev/tcp` redirects; reject path-separated executables; AST-based Python network check (folded constants, dynamic imports, local modules); method/path policy parsing; browser action normalization + eval risk; recursive secret scan in args; PolicyGate batch cap accounting + atomic check-and-record; NeverList normalized command/glob/resolved-path checks. |
| TOOLS-3,5,6,8,9,10,13,14,16,18,21 | Quote-aware heredoc stripping, bounded shell output reader, RFC 7230 header name validation, `fetch_source_rejected` provenance, proxy request body provenance, transitive import scan. |
| SCAN-2/3/4/5..16 | `HttpFetcher` uses `NetworkGuard` + guarded handlers; GraphQL WebSocket client checks `HuntScope`/`NetworkGuard` and pins addresses; linear role regexes; bounded bundle/SPA scans; charset/urljoin/recursion fixes (remaining low DoS items listed below). |
| SEC-1/2/3/4/5/6/8/9 | Cross-host redirect strips credential headers in both urllib and curl_cffi paths; IdentityJar secrets registered via redaction-only registry (no false positive in arg gate); `/proc/.../environ` aliases blocked in broker; ReDoS in redaction fixed; LLM transport refuses redirects and scrubs key from errors; provider host-change guard clears `api_key_env`. |
| REP-1..8 | Spill filename sanitization and symlink rejection; delivery honors `finding.verified: false`; verifier rejects `http.exchange`/`proxy_request`/`fetch_source_rejected`, reads only response body of harness observations; repair restricted to presentation fields; quarantine ReDoS fixed; `knowledge_retrieve`/`attack_chain` marked untrusted; compaction digest omits framed tool text; terminal output sanitized. |
| STORE-1..7 | `redact_value` redacts dict keys; evidence `media_type`/provenance redacted; budget settle records actual over-budget usage and only subtracts active reservations; keyless writes into keyed store refused; WAL init retry; recursive event payload bounding; secret redaction values extended. |
| NET-1/2/3/4/5/6/7 | `_PinningProxy` enforces scope/never-list; Firefox loopback proxy hijack enabled in `--record-proxy` mode; `_guard` fails closed on frame errors; browser profile/screenshots chmod 0700; IMAP ReDoS fixed; proxy rejects negative chunk sizes. |
| WEB-2..6 | Provider `api_key_env` overrides clear env on host change / explicit key; `/api/connections/*/models` treated as mutating in `do_GET`; `/classic` gets `frame-ancestors 'none'` + `X-Frame-Options: DENY`; terminal escape sanitizer applied to CLI/delivery/xss console paths. |
| HARNESS-1..11 | MCP coordinator tools require coordinator token generated at `serve_stdio` (mode 600) + optional `LASR_HARNESS_ALLOWED_SCOPES`; `record_finding` enforces intent evidence linkage; claim replay requires original token; JSON/input errors no longer crash server; `NaN`/`Infinity` rejected; sensitive header/query redaction broadened; absolute observation deadline; evidence byte cap and O(n) coverage dedupe; final lease fence before result append. |

## Not patched / accepted limitations

- Low-severity DoS items in some scanner regexes (quadratic form/reflection/SPA/owner-map, WebSocket frame cap) and low crash items (charset=idna, malformed IPv6 href, deep GraphQL ofType, captcha unary recursion, WS close) were not all patched; recommended follow-up pass.
- `SEC-10` short secret cutoff (8 env / 6 runtime) retained to avoid over-redacting short literals such as `true`; document the cutoff.
- `HARNESS-1` library-level `HarnessAdapter` has no auth; role separation enforced at MCP boundary. Optional `lasr harness mcp --bound-run` for worker isolation still recommended.
- `HARNESS-4`/`HARNESS-10` remain cooperative (no per-worker cryptographic identity); token replay and lease fencing hardened but not atomic across processes.

## Verification

PoCs re-run and blocked: SCAN-1, CODE-1/2/3/6, GATE-1..12 (selected), TOOLS-1/3/5/6/8/9/10/12/13/14, REP-1/2/3/4/5/7/8, STORE-1/2/3/4/5/7, SEC-1/2/3/4/5/6/8/9, NET-1/2/3, WEB-1..6, HARNESS-4/5/6/8/9/10/11.
Full suite (141 files, run in batches to stay under /tmp quota): all green except 3 pre-existing failures on unpatched HEAD `7fc7e22` (`test_dashboard_ipv6_loopback_and_close_without_start`, `test_dashboard_interactive.py::test_chat_errors_and_no_provider_fallback`, `test_runtime_v13.py::test_single_engine_proactive_compaction_below_default_budget`).

Note: OpenCode's running `lasr` MCP stdio process predates these patches; restart the session/MCP server to load them. On restart, coordinator tools (`create_run`, `add_intent`, `reopen`, `record_finding`) require `coordinator_token` from `/home/amen/.local/share/lasr/harness.db.coordinator_token` (mode 600).
