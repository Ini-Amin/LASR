# LASR Security Audit — Consolidated Report

- Repository: `Ini-Amin/LASR` → clone at `/tmp/opencode/LASR`, HEAD `7fc7e22` (audit started at `66a0e4e`; assigned paths unchanged by the 3 new commits except Rust reviewer removal)
- Method: source review + executable PoCs on Python 3.15.2, curl 8.21.0, GNU Wget2 2.3.0, `/bin/sh -> bash`; 10 parallel area audits; baseline `pytest` = 2 pre-existing environment failures (`test_dashboard_ipv6_loopback_and_close_without_start`, `test_chat_errors_and_no_provider_fallback`), assigned suites pass
- PoCs: `/tmp/opencode/sast-LASR/poc/{codemode,gate,harness,net,report,scan,secrets,store,tools,web,mine}/`
- Repo `/tmp/opencode/LASR` was left unmodified
- Subagent item volume: 110 items → ~95 unique issues after dedupe overlap; 2 critical, 31 high, ~35 medium, ~27 low/informational

Severity legend: CRITICAL > HIGH > MEDIUM > LOW.

---

## CRITICAL

| ID | Finding | File | PoC / evidence |
|---|---|---|---|
| SCAN-1 | Malicious repo `.git/config` `core.fsmonitor` executes arbitrary command during "read-only" git snapshot / CodeGraph index | `src/lasr/git_adapter.py:29-42` | `poc/scan/poc_git_fsmonitor_rce.py` (independently re-run: marker written) |
| WEB-1 | `_check_origin` bypass via HTTP request smuggling (rejected request body not drained; HTTP/1.1 keep-alive) → cross-site POST/PUT/DELETE to steering, approvals, setup, connections, hunt, chat | `src/lasr/dashboard.py:1203,1224-1253,1281-1295,1524-1530` | `poc/web/test_dashboard_smuggling.py`, `test_browser_smuggling.py`, `test_browser_file_smuggling.py` (independently re-run) |

## HIGH

### Codemode sandbox
| ID | Finding | File |
|---|---|---|
| CODE-1 | `safe_import` allowlist bypass with `str` subclass overriding `__hash__`/`__eq__` → real `os` module, file read, env, `execv` | `src/lasr/codemode_child.py:436-452` |
| CODE-2 | `gi_frame.f_builtins` / `f_globals` from allowed modules' generators exposes real builtins → os, files, env, network, kill parent (independently re-run) | `src/lasr/codemode_child.py:29-42,80-84,497` |

### Shell policy / gate (`src/lasr/gate.py`)
| ID | Finding | Location / PoC |
|---|---|---|
| GATE-1 | Protected-header filter bypass via CRLF in `-H` value and curl `-H @file` (spoof second `X-Bug-Bounty`) | `gate.py:558-560,588-604,632-644`; `poc/gate/poc_header_bypass.py` |
| GATE-2 / TOOLS-8 | curl `~/.curlrc` and wget2 `~/.config/wget/wget2rc` read by shell (no `-q`/`--no-config`); config adds out-of-scope URL, spoofs header, replaces operator header | `gate.py:754-763`, `secret_hygiene.py:67-71`; `poc/gate/poc_curl_config.py`, `poc_config_matrix.py` |
| GATE-3 / TOOLS-2 / TOOLS-4 | Allowlist bypass: bash process substitution `cat <(sh -c ...)`, `cat <(curl http://out-of-scope)`, relative binary `./ls` (basename check) copy of `/bin/sh`; my own PoC confirms procsub out-of-scope fetch + arbitrary command | `gate.py:457-468,503-508,533-535`; `poc/gate/poc_allowlist_bypass.py`, `poc_shell_escape.py`, `poc/tools/poc_1_shell_process_substitution.py`, `poc/tools/poc_13_shell_basename_allowlist.py`, `poc/mine/poc_shell_procsub.py` |
| GATE-4 / TOOLS-7 | Python network ban is lexical regex; bypass by quoted script path (`python3 "fetch.py"`) or string concat `'so'+'cket'` / helper module import | `gate.py:262-264,376-383,513-519,1318-1329`; `poc/gate/poc_python_network.py`, `poc/tools/poc_2_shell_python_network_bypass.py`, `poc/mine/poc_shell_python_net.py` |
| GATE-5 | `curl --request-target=/admin` bypasses RoE allowed_path_prefixes and PolicyGate allow/deny_paths (on-wire path differs from checked URL) | `gate.py:265-272,606-609`; `poc/gate/poc_request_target.py` |
| GATE-6 | Method detection bypass: `wget --method=DELETE`, `curl -d@file` bypass RoE allowed_methods / PolicyGate deny_methods | `policy.py:24-42`, `gate.py:1330-1354`; `poc/gate/poc_method_bypass.py` |
| GATE-7 | Browser action whitespace (`" click "`, `" eval "`, `" goto "`) bypasses approval + PolicyGate path/count rules | `gate.py:922,946,1281-1283`, `policy.py:115-185`; `poc/gate/poc_browser_action.py` |
| TOOLS-3 | Fake heredoc inside quoted string hides subsequent commands from ShellPolicy (`echo "x << EOF"` + `curl`/`sh -c`) | `gate.py:403-425,467-472,533-535`; `poc/tools/poc_19_fake_heredoc_bypass.py` |
| TOOLS-5 | `curl --follow` not in dangerous list → follows redirect to out-of-scope host and forwards identification header (independently re-run) | `gate.py:265-272`; `poc/tools/poc_8_curl_follow_flag.py` |
| TOOLS-6 | `wget --http-proxy=...` not blocked → routes request through arbitrary out-of-scope proxy | `gate.py:273-282,678-707`; `poc/tools/poc_9_wget_http_proxy_flag.py` |
| TOOLS-9 / SEC-7 / GATE-12 | Operator-secret guard scans only top-level string args; secret in nested `headers` passes and is sent; chain with codemode env read | `gate.py:992-1004`, `tools_http.py:116-124`; `poc/tools/poc_16_codemode_secret_exfil.py`, `poc/secrets/poc_gate_nested_secret.py` |

### Network / scope / secrets
| ID | Finding | Location |
|---|---|---|
| SCAN-2 | `XssScanner.HttpFetcher` has no `NetworkGuard`; in-scope hostname resolving to loopback/private is fetched (SSRF) | `xss_scan.py:460-462,534-540`; `poc/scan/poc_xss_scanner_network_guard_bypass.py` |
| SCAN-3 | GraphQL WebSocket client bypasses `HuntScope` and `NetworkGuard` (raw `socket.create_connection`) | `xss_graphql_ext.py:145-148,773-778`; `poc/scan/poc_graphql_ws_scope_bypass.py`, `poc_xss_scan_ws_out_of_scope.py` |
| SEC-1 / TOOLS-18 | urllib redirect path forwards `Authorization`, `Cookie`, `X-Api-Key`, broker secret headers on cross-host redirect | `tools_http.py:300-313`; `poc/secrets/poc_redirect_header_leak.py`, `poc/tools/poc_5_http_redirect_header_leak.py` |
| SEC-2 | `tls_fingerprint` cross-host redirect strip set misses `x-api-key`, `x-auth-token`, `x-access-token`, broker header names | `tls_fingerprint.py:36-38,253-257`; `poc/secrets/poc_tls_redirect_headers.py` |
| SEC-3 | `IdentityJar` secret header/cookie values never registered with `secret_hygiene` → target-echoed secrets reach model, events, evidence | `identities.py:342-351`, `hunt_flow.py:96-100`; `poc/secrets/poc_identity_body_leak.py` |
| SEC-4 | Broker env-dump refusal bypassed via `/proc/thread-self/environ`, `/proc/self/./environ` → broker credential exfiltrated in upload | `credential_broker.py:48-53,916-948`; `poc/secrets/poc_broker_env_exfil.py` |
| NET-1 | Browser scope guard bypassed by HTTP redirects (route callback not invoked for redirect target); operator identification + secret headers leak to out-of-scope host; never-list bypass | `browser.py:389-439,132-307,1545-1554`; `poc/net/poc_browser_redirect_scope_bypass.py`, `poc_browser_fetch_redirect_header_leak.py`, `poc_browser_redirect_neverlist.py` |
| NET-2 | `--record-proxy` mode: Firefox bypasses RecordingProxy for loopback (`no_proxies_on` not cleared) → localhost SSRF via redirect, secret headers sent | `browser.py:364-382`; `poc/net/probe_record_proxy_localhost_bypass.py` |

### Evidence / verification / reporting
| ID | Finding | Location |
|---|---|---|
| REP-1 | `OutputChokePoint.spill` path traversal via LLM tool name and symlinked `workspace/spill` → writes outside workspace | `output.py:101-123,150-154`, `tools.py:598-599,720`; `poc/report/poc_spill_traversal_engine.py`, `poc_spill_symlink.py` |
| REP-2 | Verify-stage failure (`finding.verified` verified=false) ignored by delivery reducer → finding stays confirmed proof level 3 and passes completeness gate (independently re-run) | `hunt_flow.py:401-413`, `delivery.py:244-247,442-449,78-80`; `poc/report/poc_verify_stage_downgrade.py` |
| REP-3 / TOOLS-1 | Verifier accepts agent-controlled request metadata (`http.exchange`, harness observation request headers/URL) as external proof → forged quote confirms finding (independently re-run) | `verifier.py:10-13,57-69`, `tools_http.py:526-548`; `poc/report/poc_verifier_exchange_quote.py`, `poc_harness_header_quote.py`, `poc/tools/poc_12_http_exchange_evidence_confirms_finding.py` |
| REP-4 | LLM repair turn can rewrite/drop findings, change severity, inflate `proof_summary` while passing completeness gate | `delivery.py:612-623,520-532`; `poc/report/poc_repair_delivery_integrity.py` |
| REP-5 | Quadratic ReDoS in `quarantine.ROLE_RE` and `tools_findings` role regex on newline/`<`+space-heavy target body (65k body ≈ minutes) | `quarantine.py:19-23,69,86-90`, `tools_findings.py:69-73`; `poc/report/poc_quarantine_redos.py` |
| STORE-1 | `redact_value` redacts values only, not dict keys → target-reflected header name containing operator secret leaks to model result, spill, events, benchmark records (independently re-run) | `store.py:354`, `secret_hygiene.py:94-102`; `poc/store/redaction_key_leak2.py` |

### Harness / MCP
| ID | Finding | Location |
|---|---|---|
| HARNESS-1 | Any MCP client can `create_run` with arbitrary scope → `observe_http` reaches loopback/private/metadata despite operator run scope (independently re-run) | `harness_mcp.py:40-44,176-182`, `harness.py:398-421`; `poc/harness/noauth_cross_run.py` |
| HARNESS-2 | `reopen` / `record_finding` have no coordinator authorization → worker reopens blocked intents and self-confirms findings (independently re-run) | `harness.py:1051-1118`, `harness_mcp.py:80-88,236-246`; `poc/harness/noauth_self_confirm.py`, `noauth_reopen.py` |
| HARNESS-3 | `record_finding` never checks evidence linkage to the intent → borrow external evidence from another run + constant quote → confirmed finding (independently re-run) | `harness.py:1113-1143,968-998`; `poc/harness/cross_run_evidence_reuse_mcp.py` |

### Dashboard / provider settings
| ID | Finding | Location |
|---|---|---|
| WEB-2 / SEC-8 | Arbitrary process env var exfiltration via provider `api_key_env`: probe `key_override` skips ownership check while env still wins; saved connection + `/models`/`/test` sends env value to attacker host (full browser chain proven) | `provider_settings.py:579-593,621-671,702-733,848-897`; `poc/web/test_probe_env_override.py`, `test_dashboard_env_exfil.py`, `test_browser_env_exfil.py`, `poc/secrets/poc_provider_host_change_bypass.py` |

---

## MEDIUM

| ID | Finding | Location |
|---|---|---|
| GATE-8 | `browser action=xss_probe` (and other schema actions) skipped by PolicyGate path/method/count rules | `gate.py:1280-1283`, `policy.py:115-117` |
| GATE-9 | `browser action=eval` classified low risk → runs without approval in ask/block modes | `gate.py:921-924,945-947` |
| GATE-10 | PolicyGate request caps bypass: multiple URLs in one shell command + check/record race | `policy.py:159-227`, `gate.py:1388,1433` |
| GATE-11 | NeverList shell bypass: leading whitespace/newline, `-fr`, quoting, globs `~/.ss?`, workspace symlink read of `.env` | `runtime_security.py:48-55,226-268` |
| CODE-3 | Raw stdout protocol injection via `copyright._Printer__lines` (also file read via `_Printer__filenames`) | `codemode_child.py:454-460`, `tools_codemode.py:410-421` |
| CODE-4 | Parent timeout not enforced while writing RPC response (blocking stdin) or during inner tool call | `tools_codemode.py:348-383,410-459` |
| CODE-6 / TOOLS-20 | `sanitized_shell_env` suffix regex misses `PGPASSWORD`, `MYSQL_PWD`, `AWS_ACCESS_KEY_ID`, `DATABASE_URL` | `secret_hygiene.py:9,67-71` |
| SCAN-4 | `xss_ai.validate_template` allowlist bypass via HTML-entity URLs + `eval(atob(...))` from target-influenced LLM output | `xss_ai.py:542-544,602-614` |
| SCAN-5 / SCAN-8 | Quadratic `<form>....*?</form>` regex in `surface` and `xss_upload` → DoS per response | `surface.py:32,486`, `xss_upload.py:587-589` |
| SCAN-6 | Quadratic `analyze_reflection`/`classify_context` on repeated marker | `xss_scan.py:765-770,710-755` |
| SCAN-7 | Quadratic nearest-route search in `mine_routes_from_bundle` on malicious JS bundle | `xss_scan.py:911-912` |
| SCAN-9 | Unbounded WebSocket frame/fragment buffering in GraphQL ext | `xss_graphql_ext.py:226-257` |
| SCAN-10 | Quadratic `_owner_map` in CodeGraph indexing on many symbols | `codegraph.py:220-235` |
| SEC-5 | ReDoS in `redaction._TEXT_PATTERNS[1]` userinfo regex (2MB scrape before truncate) | `redaction.py:24,94-100` |
| SEC-6 | `OpenAICompatibleProvider._urllib_transport` follows redirects and forwards API key | `llm.py:167-174` |
| SEC-9 | Provider/gateway error bodies echoed into errors/events/settings without key redaction | `llm.py:255-270`, `providers.py:707-710` |
| REP-6 / TOOLS-15 / HARNESS-13 | `knowledge_retrieve`, `attack_chain`, harness `observe_http` not marked `_untrusted` / no nonce framing; `knowledge_retrieve` also bypasses never-list check | `tools_knowledge.py:249-266`, `tools_base.py:735-740`, `tools_http.py:1006-1009` |
| REP-7 | Compaction digest extracts target text out of nonce frame into user-role message | `engine.py:176-194`, `runtime_context.py:394-413,447-456` |
| REP-8 / WEB-5 | Terminal escape injection from target evidence through CLI/delivery Markdown/home TUI (OSC 52, CSI) | `delivery.py:678-684`, `cli.py:878-881`, `skills.py:870`, `home_tui.py:160-162` |
| HARNESS-4 / STORE-8 | Claim idempotent replay returns live fencing token given public `lease_owner` + documented idempotency key | `harness.py:525-548,1242` |
| HARNESS-5 | Malformed JSON/args (1e400, media_type dict, deep array, huge int) kill MCP stdio server with traceback | `harness_mcp.py:145-157,253-266` |
| HARNESS-6 | Sensitive header/query redaction is incomplete blocklist (`X-Session`, `X-Goog-Api-Key`, `auth_token`) → stored + forwarded on redirect | `harness_observation.py:34-42,132-152,311-314` |
| HARNESS-7 | IPv6 scope `scheme://[addr]:port` parsed without brackets → authorizes different IPv6 host on any port | `harness.py:149-157`, `harness_observation.py:61-72` |
| HARNESS-9 | `observe_http` timeout not a total deadline → slow-drip holds single-threaded MCP server | `harness_observation.py:211-261` |
| HARNESS-10 | Lease fencing race: stale worker can append result after takeover | `harness.py:928-963`, `leases.py:198-218` |
| HARNESS-11 | Unbounded `record_evidence`; coverage dedup O(n²) → disk/CPU DoS | `harness.py:757-800,723-728,349-354` |
| TOOLS-10 | Codemode `setattr` + `copyright._Printer__filenames` → arbitrary file read outside workspace | `codemode_child.py:29-33,454-460` |
| TOOLS-11 | curl `-n` / `--netrc-optional` not blocked → reads `~/.netrc` | `gate.py:265-272,626-629` |
| TOOLS-12 | Allowlisted `sort --compress-program=/bin/sh` executes model file content (RCE; independently re-run) | `gate.py:255-261,510-519,864-866` |
| TOOLS-13 | `--record-proxy` stores model request body as external `proxy` evidence → confirms finding | `proxy.py:80-89` |
| TOOLS-14 | `fetch_source` hash-mismatch bytes still stored & accepted as evidence → confirmed finding | `tools_knowledge.py:166-183,466-473` |
| TOOLS-16 | Shell `communicate()` buffers unbounded output before cap → `cat /dev/zero` OOM (~500MB RSS) | `tools_shell.py:88-90,117-133` |
| TOOLS-17 | Invalid header name (`"X-Bug-Bounty "`) accepted → target drops identification header | `tools_http.py:116-124` |
| TOOLS-19 | `risk` mode misclassifies `uniq INPUT OUTPUT` / `sort -oout` as read-only → writes `~/.bashrc` without approval | `gate.py:851-897,919-920` |
| STORE-2 | `put_evidence` stores target-controlled `media_type` / provenance raw in DB | `store.py:487-513` |
| STORE-3 | Budget settle releases reservation and drops paid usage on `BudgetExceeded`; settlement/reviewer continue | `reliability.py:291-304`, `budget.py:189-216` |
| STORE-4 | Expired reservation double-subtraction allows committed spend 2× budget | `budget.py:86-91,184-190` |
| STORE-5 | Keyless `EventStore` writes plaintext into already-encrypted DB; whitespace key disables env key | `store.py:198-219,371-376,499-503` |
| NET-3 | Service-worker and WebSocket requests bypass browser route guard (never-list/scope) | `browser.py:389-439` |
| NET-4 | IMAP OTP extraction quadratic ReDoS (16k body ≈ 4-8s; 25 messages ≈ 105s) | `imap_client.py:47-54,348-353` |
| NET-6 | RecordingProxy self-recursion (request to own URL) → unbounded threads/FDs | `proxy.py:337-357` |
| WEB-3 | State-changing `GET /api/connections/<name>/models` bypasses Origin/Sec-Fetch-Site checks; can send env secret cross-site | `dashboard.py:1439-1441,1338-1346` |
| WEB-4 | Clickjacking on `/classic` (no `frame-ancestors` / `X-Frame-Options`) | `dashboard.py:1273-1279` |
| SEC-3-adjacent | Identity/cookie secret not registered (see HIGH SEC-3) | — |

## LOW

- CODE-5: counterdeception scan omits child `error`/`result_error`
- CODE-7: malformed stdout (surrogate / non-object frame) skips `finish()` → missing `codemode.script_end` & stats
- CODE-8: `SandboxLimits.max_output_bytes` ignored for `execute_code`
- SCAN-11: `Content-Type: charset=idna` raises uncaught `UnicodeError`, aborts scan
- SCAN-12: malformed IPv6 link `href="http://["` raises uncaught `ValueError` from `urljoin`
- SCAN-13: deep `ofType` recursion in GraphQL `parse_type_ref` → `RecursionError`
- SCAN-14: WebSocket close/error escapes `GraphQLExtLane.run()`
- SCAN-15: deeply nested unary minus in captcha → `RecursionError`
- SCAN-16: terminal escape injection in `xss_ux`/`xss_scan` console output
- SEC-10: secret env < 8 chars / runtime < 6 chars never redacted
- SEC-11: `ProviderStore.load()` does not enforce mode 600 on existing `providers.json`
- WEB-6: Python & Rust redaction miss `secret_key`, `aws_secret_key`, `passphrase`, `password=<value>`
- HARNESS-8: `NaN`/`Infinity` in budget/usage passes and emits invalid JSON
- HARNESS-12: `max_rabbit_hole_calls` counts only top-level calls; codemode inner probes bypass
- STORE-6: concurrent EventStore init race on `PRAGMA journal_mode=WAL` → `database is locked`
- STORE-7: event payloads unbounded; nested response headers (~5.4MB) bypass `_bounded_for_store`
- NET-5: browser profile dir 0755 and `cookies.sqlite`/`places.sqlite` 0644 (session cookies world-readable)
- NET-7: RecordingProxy chunked decoder accepts negative chunk sizes (`-1` bypasses body cap; `-5` crashes)
- TOOLS-21: `read_file`/`inspect_evidence` allocate full file before cap
- Functional: `knowledge_evaluation.citation_metrics()` `UnboundLocalError` at `src/lasr/knowledge_evaluation.py:316` when `knowledge.source_fetched` has `expected_sources` + `intent_id` (directly reproduced)
- Functional: `xss_scan.py:6157` references `feed.urls` which `KatanaFeed` lacks (`--katana` breaks after run)
- Functional: `python3 -m lasr.harness_mcp` has no `__main__`; must use `lasr harness mcp --db <db>`
- Functional: `parse_retry_after("nan")` returns NaN → zero backoff

---

## KILLED / NON-FINDINGS (summary)

- URL policy ambiguity (userinfo, backslash, unicode, non-canonical IP, IPv6 zone, port) — all rejected; `HuntScope` wildcard suffix correct; `NetworkGuard` private/loopback/metadata/DNS-rebind checks + pinned connect correct
- SQL injection flags in `store.py`/`budget.py` (bandit B608) — SQL fragments are constants, values parameterized
- Evidence crypto: scrypt + per-blob salt/nonce + encrypt-then-MAC + AAD binding; tamper/wrong key rejected; no plaintext fallback when key set
- Hash-chain / snapshot / benchmark chain tamper detection; append-provided `prev_hash` not possible
- Leasing manager ABA/race (except harness commit TOCTOU); vault/identity/provider file perms (except provider load / browser profile)
- Dashboard/workspace/classic/report-reader/Rust viewer XSS: `textContent`/escape everywhere, no innerHTML sinks; browser-verified
- Dashboard SSE/header/path traversal/redacted_settings leak; direct Host/Origin header bypass (WEB-1 is the real bypass)
- Shell `$()`/backtick/find -exec/known dangerous curl/wget flags; CRLF in header values; exact-name identify header override
- File tool traversal/symlink escape (`_confined`); pack/skill path traversal, archive/YAML; research_scrape SSRF; release-gate path checks
- XXE/entity expansion in `surface.parse_sitemap` on expat 2.9; command injection in katana (argv list); report viewer XSS; TUI curses escaping; SHA-1 in `xss_graphql_ext` (RFC 6455); OOB token predictability/SSRF; IMAP TLS/search injection/attachment write; safety lab intentional XSS; local_lab constructor host (only loopback CLI entry)
- Documentation non-goals: shell is operator-trusted not a sandbox; quarantine metadata alone is not enforcement; unkeyed DB plaintext is documented

## Suggested Fix Order

1. **Stop-the-bleed (critical/high, small diffs):** SCAN-1 (`git -c core.fsmonitor=false -c core.hooksPath=/dev/null` + sanitized git env), WEB-1 (close/drain body on all rejections; `Connection: close`), GATE-1/2/5/6 (reject CR/LF and `@file` headers, add curl `-q`, wget `--no-config`, `--request-target`, `--follow`, wget proxy/method flags), GATE-3 (reject `<(`/`>(`, no relative paths), GATE-4 (remove python from shell allowlist or sandbox), SEC-1/SEC-2/TOOLS-18 (strip credential headers on cross-host redirect or refuse redirects), SEC-4 (`/proc` canonicalization), CODE-1 (require `type(name) is str`), CODE-2 (block frame attrs / run codemode in real OS sandbox), NET-1/NET-2 (enforce scope+never-list in `_PinningProxy` and set loopback proxy prefs in both branches), WEB-2/SEC-8 (never resolve `api_key_env` on host change / require ownership everywhere), REP-1 (sanitize spill filename, reject symlink spill dir), REP-2/REP-3/REP-4 (honor `verified:false`, exclude request metadata from proof, restrict repair fields), HARNESS-1/2/3 (auth roles, intent evidence linkage), STORE-1 (redact dict keys).
2. **Isolation & verification hardening:** codemode/seccomp/container default; nonce framing for `knowledge_retrieve`/`attack_chain`/harness observation; compaction never lifts untrusted content; budget settle accounting; keyless writes into keyed store; provider/gateway error redaction.
3. **DoS & robustness:** replace quadratic regexes with parsers/linear scans (forms, reflection, owner map, OTP, quarantine, redaction), bound shell/mcp/evidence outputs, total deadlines, lease atomicity, JSON-RPC error handling.

All PoC paths are relative to `/tmp/opencode/sast-LASR/poc/`.
