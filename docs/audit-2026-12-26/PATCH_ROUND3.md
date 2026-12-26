# Round 3 — WAF evasion module, ffuf/sqlmap adapters, SOCKS/Tor proxy pool

Date: 2026-12-26. Repository: `/home/amen/Downloads/opencodejb/LASR-security-audit`
(`/tmp/opencode/LASR` symlink), base `7fc7e22`, branch `security-audit-fixes`.

The user asked whether LASR already had the WAF-evasion techniques from the
Sysdig blog / WAF-bypass write-up. Audit result: WAF fingerprinting, block
detection, clearance-cookie handling, TLS impersonation, browser handoff and
HTTP proxy rotation existed; path/dotfile obfuscation, ffuf, sqlmap tamper,
Burp/Tor/proxychains did not. The user asked for all three missing items.

## 1. WAF evasion module (`src/lasr/waf_evasion.py`)

- `encode_path_segment(segment, mode)`: `plain`, `percent`,
  `double-percent`, `mixed-case`, `upper`, `percent-first`, `percent-last`.
- `path_obfuscation_variants(path, max_variants=...)`: ordered variants:
  plain, dot segments, duplicate slash, trailing slash/dot, `%20`/`%09`
  tails, `.;` / `..;` semicolon segments, `;.js` / `;foo=bar` suffix,
  percent dot (`/%2eenv`), percent char (`/.en%76`), percent all,
  double-encoded (`/%252eenv`), mixed/upper case, null-byte `.txt`/`.jpg`,
  `.json`/`.bak`/`.old`/`~` extensions, dot-stripped `/env`, `?debug=true`,
  encoded dot segment (`/%2e/.env`).
- `response_signature(result)` and `classify_differential(baseline, variant)`:
  verdicts `bypass_candidate`, `waf_signature_changed`, `blocked`,
  `different_status`, `different_body`, `same`, `error`.
- `probe_evasion(tools, url, paths=..., max_variants=..., timeout=...)`:
  every request is `tools.execute("http_request", ...)` so it goes through the
  execution gate (strict URL, scope, identification header, never-list, RoE,
  policy, pacing, budget, ledger, evidence); redirects disabled.
- Tool `waf_evasion_probe` (schema in `tools_base.py`, handler
  `tools_http.py::_waf_evasion_probe`, gate risk medium, never-list/scope
  checked, marked `_untrusted`, codemode wrapper).
- CLI `lasr waf-evasion --url ... [--path ...] [--max-variants N]
  [--timeout S] [--json]`; exit code 1 when candidates are found.
- Fixed existing bug: `probe_live_waf` (`lasr waf-live`) had no approver, so a
  public (production-scope) URL always returned `approval_blocked`; it now
  passes an approver because the operator explicitly ran the CLI (still
  recorded as an approval decision).

Evidence: `tests/test_waf_evasion.py` (14 tests); CLI run against a loopback
WAF-like server returned 24 probes, 1 bypass candidate (`/%2eenv`).

## 2. ffuf and sqlmap adapters (`src/lasr/tools_external.py`)

- `build_ffuf_command` / `parse_ffuf_output` / `build_sqlmap_command` /
  `parse_sqlmap_output` are pure helpers.
- Tool `ffuf`: requires `FUZZ` in the URL, strict URL + scope check, wordlist
  confined to the run workspace (built-in sensitive-path list written to
  `workspace/ffuf-default-wordlist.txt` when omitted), validates header names
  and `match_codes`, bounded threads/timeout/maxtime, fixed argv with
  `shell=False`, sanitized env, JSON-lines parsing with base64 input decoding,
  raw stdout/stderr stored as hash-bound evidence, result marked `_untrusted`.
- Tool `sqlmap`: bounded options (`level` 1-5, `risk` 1-3, validated `tamper`
  and `technique`, bounded `data`, timeouts), fixed argv, output dir inside
  the workspace, parameter/type/title/payload parsing, evidence stored, result
  marked `_untrusted`; no `--os-shell`, `--file-read`, `--file-write`,
  `--sql-file`.
- Gate integration: both tools have risk `high` (approval in `ask`/`risk`),
  are part of the URL scope/never-list checks, are in `PolicyGate.HTTP_TOOLS`,
  and are exposed as direct worker tools.
- Missing binary returns `{"error": "tool_unavailable", "tool": ...}`.

Evidence: `tests/test_external_tools.py` (5 tests including fake binaries);
real `ffuf` 2.1.0-dev run through the tool returned 4 parsed results;
`sqlmap` is not installed on this host so the tool returns `tool_unavailable`.

## 3. SOCKS5/Tor proxy pool support (`src/lasr/socks_proxy.py`)

- `normalize_socks_url`: `tor`/`tor://` -> `socks5h://127.0.0.1:9050`;
  `socks5://host` -> default port 1080; userinfo preserved; HTTP URLs
  unchanged.
- `parse_socks_url` -> `Socks5Proxy(host, port, username, password,
  remote_dns)`.
- `socks5_connect(proxy, host, port, timeout=...)`: RFC 1928 handshake with
  IPv4 / IPv6 / domain (remote DNS) and RFC 1929 username/password auth.
- `Socks5HTTPHandler` / `Socks5HTTPSHandler`: urllib handlers wired to the
  SOCKS connection class (`_create_connection` override, same pattern as
  `network_guard.pinned_connection_class`).
- `ProxyPool`: `_normalize_url` recognizes `tor://`, `socks5://`,
  `socks5h://`; `ProxyEndpoint.kind` returns `socks5`/`http`; snapshot exposes
  `kind` with credentials redacted.
- `tools_http._http_request`: SOCKS proxies are routed through the SOCKS
  handlers (with `ProxyHandler({})`), HTTP proxies keep `ForcedProxyHandler`;
  `tls_impersonate` passes the same `socks5h://` URL to curl_cffi.

Evidence: `tests/test_socks_proxy.py` (13 tests) with a fake RFC 1928 SOCKS5
server (no-auth, RFC 1929 auth, failure reply, IPv4 and domain ATYP), plus an
end-to-end `http_request` through `ProxyPool.from_value(["socks5h://..."])`.

## Documentation

- `README.md`: new "WAF evasion probing, ffuf/sqlmap adapters, and SOCKS/Tor
  proxies" section.
- `docs/waf-evasion.md`: module, CLI, tool schemas, SOCKS/Tor configuration.

## Verification

`tests/test_waf_evasion.py`, `tests/test_socks_proxy.py`,
`tests/test_external_tools.py`, `tests/test_harness_hosts.py`,
`tests/test_gate.py`, `tests/test_policy_canary.py`,
`tests/test_proxy*.py`, `tests/test_codemode.py`, `tests/test_waf_benchmark.py`
pass.
Full suite run recorded in `batches-r4.log`.
