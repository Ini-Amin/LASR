# LASR

Event-sourced, graph-driven pentest runtime. Python 3.11+, standard-library core, optional extras for browser, TLS fingerprinting, code graph, tokenizers, embeddings.

This branch is the lean runtime-only release tree: `pyproject.toml`, `README.md`, `LICENSE`, and `src/lasr` (runtime code, dashboard assets, and bundled offline packs). Tests, development docs, repo-scan research, benchmarks, helper scripts, UI, and the Rust review utility live on the `full` branch.

## Quick start

No API key or network needed for the offline quickstart.

```bash
git clone https://github.com/Ini-Amin/LASR.git
cd LASR
python -m venv .venv
source .venv/bin/activate
python -m pip install .
lasr quickstart --demo
```

Windows PowerShell activation: `.\.venv\Scripts\Activate.ps1`.

Optional dependency extras:

```bash
python -m pip install ".[browser]"       # Camoufox browser challenge handoff
python -m pip install ".[fingerprint]"   # curl_cffi TLS impersonation
python -m pip install ".[codegraph]"     # tree-sitter code graph
python -m pip install ".[tokenizers]"    # exact token accounting
python -m pip install ".[embeddings]"    # sentence-transformers retrieval
```

## First hunt

Configure a provider once:

```bash
lasr init
```

Or use environment variables for any OpenAI-compatible endpoint:

```bash
export LASR_LLM_BASE_URL="https://api.openai.com/v1"
export LASR_LLM_API_KEY=<redacted>
export LASR_LLM_MODEL="gpt-4o"
```

Run against the loopback lab target:

```bash
lasr lab --port 8765
lasr hunt --target http://127.0.0.1:8765 \
  --goal "Recon the lab and record one fact" \
  --db ./lasr.db
```

`lasr init --smoke` runs an offline scripted hunt against the local lab with no API key.

Scope is an explicit host allowlist built from `--target` plus `--scope` hosts or `*.wildcards`. Every tool call passes the same execution gate. See `lasr hunt --help` for team/single mode, role providers, budgets, reviewer controls, proxy, and pacing flags.

## Main commands

```bash
lasr --help
lasr quickstart --demo
lasr safety-demo --db ./lasr-safety-demo.db
lasr demo --db ./lasr-demo.db
lasr benchmark
lasr waf-bench
lasr waf-live --url https://example.test
lasr opplan --file plan.json --json
lasr vulnintel enrich --ghsa advisories.json --kev kev.json --epss epss.csv --json
lasr sessions list --db ./lasr.db
lasr sessions show RUN_ID --db ./lasr.db
lasr dashboard --db ./lasr.db --port 8787
lasr skills list
lasr packs list
lasr lab --port 8765
lasr safety-lab --port 8766
```

## Runtime notes

- Everything runs locally; state is written to the SQLite event store passed with `--db` and the per-run workspace directory.
- Bundled offline skills, taxonomy data, and dashboard assets are included in the installed package under `src/lasr/data` and `src/lasr/dashboard_assets`.
- Browser automation (`.[browser]`) is optional; HTTP tooling works without it.
- `lasr waf-bench` runs deterministic loopback scenarios covering browser challenge handoff, WAF ladder, pacing, surface recon, playbooks, and proxy/TLS identity. Install `.[browser,fingerprint]` for the full score; the browser and TLS scenarios need those extras.
- `lasr waf-live` probes one live URL for WAF signals; add `--no-browser` for an HTTP-only probe.
- Rules of Engagement: pass `--roe roe.json` to `lasr hunt` for a fail-closed contract covering hosts, methods, path prefixes, allowed/denied tools, approval-required tools, and the validity window. Missing or malformed fields fail closed.
- OPPLAN: `lasr opplan --file plan.json` validates a dependency DAG, rejects cycles and unknown dependencies, and reports ready, failed, and blocked nodes.
- Output quarantine: untrusted tool results with prompt-injection signals carry `_quarantine` metadata at the output choke point, with actions `allow`, `wrap`, or `quarantine`.
- Vulnerability intelligence: `lasr vulnintel enrich` merges local GHSA advisories with CISA KEV and EPSS files offline and ranks them by priority.
- SQLite schema changes run through versioned migrations recorded in `schema_migrations`.

## Full development tree

Tests, architecture notes, benchmark evidence, repo-scan research, plans, and the Rust review utility are kept on the `full` branch:

```bash
git clone -b full https://github.com/Ini-Amin/LASR.git
```

## License

Apache-2.0. See `LICENSE`.
