# WAF evasion, external fuzzers, and SOCKS/Tor egress

This page covers three additions built on top of the existing WAF canary
(`canary.py`), WAF resilience ladder (`waf.py`) and proxy pool
(`proxy_pool.py`).

## Path/dotfile obfuscation probing (`waf_evasion.py`)

```bash
lasr waf-evasion --url https://portal.example.test --path /.env --json
```

- Generates ordered obfuscation variants for each `--path` (default `/.env`):
  dot segments (`/./.env`), duplicate/trailing slashes, semicolon path
  parameters (`/.;/.env`, `/..;/.env`, `;.js`, `;foo=bar`), single percent
  encoding (`/%2eenv`, `/.en%76`, `/%2e%6e%76`), double encoding
  (`/%252eenv`), null-byte suffixes (`/.env%00.txt`), extensions
  (`/.env.json`, `.bak`, `.old`, `~`), mixed/upper case, dot-stripped
  (`/env`), query padding (`?debug=true`), encoded dot segment (`/%2e/.env`).
- Every probe is a normal `http_request` through the execution gate: strict
  URL, host scope, identification header, never-list, RoE, operator policy,
  pacing, budget and evidence. Redirects are disabled so block signatures stay
  visible.
- Compares each variant to the plain baseline by signature: status, body
  SHA-256, length, content type, server header, WAF signals (`_canary`),
  WAF decision (`_waf`).
- Verdicts: `bypass_candidate` (baseline blocked, variant not blocked),
  `waf_signature_changed` (both blocked but signature differs), `blocked`,
  `different_status`, `different_body`, `same`, `error`.
- Exit code is 1 when candidates exist, 0 otherwise.

The same functionality is exposed as the `waf_evasion_probe` tool:

```json
{"url": "https://portal.example.test", "paths": ["/.env"],
 "max_variants": 24, "timeout": 30}
```

The result is marked `_untrusted` like other target-derived tool results.

## External fuzzer adapters (`tools_external.py`)

Both run a fixed argv (no shell) inside the run workspace, have risk `high`
(approval in `ask`/`risk` modes), and are recorded as untrusted results with
hash-bound evidence of stdout/stderr.

### `ffuf`

```json
{"url": "https://target.example/FUZZ", "wordlist": "words.txt",
 "method": "GET", "headers": {"X-Test": "1"}, "match_codes": "200,204",
 "threads": 10, "timeout": 10, "max_time": 60}
```

- The URL must contain the `FUZZ` keyword and be inside host scope.
- `wordlist` must be inside the run workspace. When omitted, a small built-in
  sensitive-path list is written to `workspace/ffuf-default-wordlist.txt`.
- ffuf is invoked with `-json -noninteractive -s`; newline-delimited JSON
  records are parsed into `{url, input, position, status, length, words,
  lines, content_type, redirectlocation, duration_ms}` with base64 input
  values decoded.
- If `ffuf` is not on PATH the tool returns `{"error": "tool_unavailable"}`.

### `sqlmap`

```json
{"url": "https://target.example/item?id=1", "tamper": "space2comment,randomcase",
 "level": 2, "risk": 1, "technique": "BEU", "data": "id=1",
 "timeout": 15, "proc_timeout": 300}
```

- Bounded option set only: `level` 1-5, `risk` 1-3, validated `tamper`
  names and `technique` letters, optional POST `data`. Flags such as
  `--os-shell`, `--file-read`, `--file-write`, `--sql-file` are not exposed.
- Output is parsed into `{parameter, type, title, payload}` findings.
- If `sqlmap` is not on PATH the tool returns `{"error": "tool_unavailable"}`.

## SOCKS5 / Tor proxy pool support (`socks_proxy.py`)

The proxy pool accepts SOCKS5 URLs anywhere a proxy pool value is accepted
(`LASR_PROXY_POOL` env, `lasr hunt --proxy-pool` / `--proxy-file`,
`ProxyPool.from_file` / `ProxyPool.from_value`, and the `proxy_pool`
constructor arguments):

```
LASR_PROXY_POOL="socks5h://127.0.0.1:9050"
LASR_PROXY_POOL="tor://"
LASR_PROXY_POOL="socks5://user:pass@127.0.0.1:1080"
```

- `tor` / `tor://` canonicalizes to `socks5h://127.0.0.1:9050`.
- `socks5://` and `socks5h://` are supported; missing ports default to 1080.
  `socks5h` (and `tor://`) send the destination hostname to the proxy so DNS
  resolves remotely, which Tor requires.
- Optional RFC 1929 username/password auth from the proxy URL userinfo.
- urllib requests use the stdlib `Socks5HTTPHandler` / `Socks5HTTPSHandler`;
  `tls_impersonate` requests pass the same URL to curl_cffi.
- `ProxyPool.snapshot()` reports each endpoint's `"kind"` (`socks5` or
  `http`) with credentials redacted.
