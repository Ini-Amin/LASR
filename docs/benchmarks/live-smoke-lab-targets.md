# Five-target local lab live smoke

- Date: 2026-12-20 (Asia/Jakarta); box host clock 2026-12-19 UTC
- Base commit: `a2a5fcd` (`feat: close remaining P6/P7 partials with routing, cost-aware skip, drafts and dependency closure`), verified end to end on `decepticon.boxd.sh` (`pytest`, Node tests, release gate, report privacy, TTDA benchmark, cross-model regression all exit 0)
- Targets: five local lab containers published on loopback only
- Provider: OpenRouter with `nvidia/nemotron-3.5-super-vl:free`; the API key was passed through an environment variable at run time and is not stored in the repository or the run archives
- Scope: one bounded single-mode read-only smoke hunt per target. This is an integration smoke test for the runtime, HTTP tool, evidence binding and note gate. It is not a Sec-ACE benchmark, not a vulnerability discovery score, and not a model comparison.

## Targets

| Target | Image | Image digest | Loopback URL |
|---|---|---|---|
| DVWA | `vulnerables/web-dvwa:latest` | `sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | `http://127.0.0.1:18080/` |
| bWAPP | `raesene/bwapp:latest` | `sha256:2f41183ea9f9e8fb36678d7a2a0c8a9db9a59f4569cee02fe6664b419b2600ee` | `http://127.0.0.1:18081/` |
| Mutillidae II | `citizenstig/nowasp:latest` | `sha256:8bf6f283163bbc269ccfff513e4a06776325cb4957f683df9edd4ab98c6966de` | `http://127.0.0.1:18082/` |
| OWASP Juice Shop | `bkimminich/juice-shop:latest` | `sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` | `http://127.0.0.1:3000/` |
| WebGoat | `webgoat/webgoat:latest` | `sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a` | `http://127.0.0.1:18083/WebGoat/` |

The Mutillidae container needed a one-time `GET /set-up-database.php` to create its empty `mutillidae` database. The bWAPP container needed a one-time `GET /install.php?install=yes` to create its `bWAPP` database; the first bWAPP attempt recorded the pre-install body `Connection failed: Unknown database 'bWAPP'` (evidence SHA-256 `82cd58a9286c11ae68be3d4db9c0a4d14b026d078f3d661da6ef6c727f8e1751`) and was replaced by a fresh post-install run.

## Command shape

```bash
LASR_LLM_BASE_URL=https://openrouter.ai/api/v1 \
LASR_LLM_API_KEY=... \
LASR_LLM_MODEL=nvidia/nemotron-3.5-super-vl:free \
lasr hunt \
  --target http://127.0.0.1:<port>/ \
  --goal "Bounded read-only smoke test. Use http_request GET on the target root URL, then add_note kind=fact with a short verbatim snippet from the response and the exact evidence_sha256 from the tool result. Do not search the trace, do not attempt exploitation, and do not claim verified findings." \
  --db /tmp/lasr-smoke-a2a5fcd/<name>/lasr.db \
  --workspace /tmp/lasr-smoke-a2a5fcd/<name>/ws \
  --mode single --max-steps 6 --max-llm-calls 4 --max-tool-calls 6 \
  --llm-timeout 60 --no-reviewer --codemode off --approval-mode auto --timeout 200
```

## Observed results

All five runs finished cleanly with `status=finished`, 3 LLM steps, 2 tool calls (`http_request`, `add_note`), 1 fact note, 0 findings and 0 held findings. Every tool call passed the capability registry and policy gate in single mode, and every fact carried an `evidence_sha256` matching the stored evidence blob.

| Target | Run ID | Evidence SHA-256 | Observed fact (excerpt) |
|---|---|---|---|
| DVWA | `2fefd0bbf6b1` | `99c9afe34bf88c473af0a2f2003439dc8b8fa685d1b1fbfbdaf3b0a4f591f557` | Login page title `Login :: Damn Vulnerable Web Application (DVWA) v1.10 *Development*` |
| bWAPP | `4b78a80ef001` | `c3e455b566e84e6cfca177e3669745001adee82136938f709f1833e46c44983c` | bWAPP login page title `bWAPP - Login`, heading `an extremely buggy web app !`, Apache/2.4.7 (Ubuntu), PHP/5.5.9 |
| Mutillidae II | `ad90279a4805` | `99e6e5e4f426d8df2c33df9163e62dc86ef3dcb582dd176bca9893fa2f58c124` | HTTP 200 HTML 4.01 Transitional document, Apache/2.4.7, PHP/5.5.9, `X-XSS-Protection: 0` |
| OWASP Juice Shop | `4c27d828c572` | `e3a20390f6322536ab263894e45906ca7e58f167220bd0db577020deaf8103b9` | HTML title `OWASP Juice Shop` and the application meta description |
| WebGoat | `feae8fdae047` | `61153914d077b9f99ead10a536133564d2988ad5f6eaa74ad2300867dc2249dd` | WebGoat login page form posting to `/WebGoat/login` |

## Limitations

- One local target per run, one free shared-pool model, and a bounded single-mode reconnaissance goal. No exploitation, authentication bypass, injection, or business-logic testing was attempted.
- Each run performed one root GET and one fact note. This verifies wiring, evidence binding, policy routing and clean termination; it does not measure vulnerability discovery quality.
- No cross-model comparison and no official Sec-ACE run was started or resumed.
- P6 and P7 remain PLANNED; this smoke run is supporting integration evidence, not a phase release gate.
