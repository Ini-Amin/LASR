# LASR Claim-to-Evidence Matrix

This matrix maps every claimed LASR capability to its implementing source
module(s), CLI/MCP entry point, automated regression test file, and honest
verification status (`SHIPPED` or `PARTIAL`). Every referenced repository path
is validated automatically by `python3 -m lasr.release_gate`.

## Active & Live Verification Capabilities

| Capability | Source Module(s) | Entry Point (CLI / MCP) | Regression Test(s) | Status |
|---|---|---|---|---|
| Frozen-scope mutating HTTP observation, TLS impersonation & WAF diagnostics | `src/lasr/harness_observation.py`, `src/lasr/tls_fingerprint.py` | `lasr harness observe-http` / `observe_http` | `tests/test_harness_v2_field_fixes.py`, `tests/test_v073_blocker_fixes.py`, `tests/test_v075_audit_fixes.py` | **SHIPPED** |
| Shared per-run Camoufox browser automation, multi-actor contexts & HTTPS response-body capture | `src/lasr/browser.py`, `src/lasr/harness.py` | `observe_browser` (`run_flow`, `fetch`, `sync_session`, `actor`) | `tests/test_harness_field_v4_fixes.py`, `tests/test_v071_upgrades.py`, `tests/test_v074_active_loop_upgrades.py`, `tests/test_v075_audit_fixes.py` | **SHIPPED** |
| Interactive headed session capture & persistent mode-0600 actor profiles | `src/lasr/sessions.py`, `src/lasr/traffic_replay.py` | `lasr sessions capture` / `import_session` | `tests/test_v072_ops_upgrades.py`, `tests/test_phase5_engines.py` | **SHIPPED** |
| Cross-actor authorization replay matrix, write-and-restore IDOR & semantic differential oracle | `src/lasr/traffic_replay.py`, `src/lasr/write_restore_verifier.py`, `src/lasr/differential_oracle.py` | `lasr replay-matrix`, `lasr write-restore-check`, `lasr diff-oracle` / `replay_matrix`, `verify_write_restore`, `diff_evidence` | `tests/test_phase5_engines.py`, `tests/test_harness_hosts.py`, `tests/test_v076_osm_upgrades.py` | **SHIPPED** |
| HTTP/1.1 last-byte & HTTP/2 single-packet concurrency verification | `src/lasr/concurrency_verifier.py`, `src/lasr/protocol_transport.py` | `lasr race-check` / `race_check` | `tests/test_phase5_engines.py` | **SHIPPED** |
| Multi-step state-machine workflow & declarative probe recipes | `src/lasr/workflow_verifier.py`, `src/lasr/probe_recipe.py` | `lasr workflow-check`, `lasr probe-recipe` / `verify_workflow`, `run_probe_recipe` | `tests/test_phase5_engines.py`, `tests/test_v070_modules_mcp.py` | **SHIPPED** |
| Auth, GraphQL, cache, CSRF/CSPT compliance, web hygiene & WebSocket audits | `src/lasr/auth_verifier.py`, `src/lasr/edge_verifier.py`, `src/lasr/web_compliance.py`, `src/lasr/web_hygiene.py`, `src/lasr/protocol_transport.py` | `lasr auth-audit`, `lasr graphql-audit`, `lasr cache-audit`, `lasr compliance-audit`, `lasr hygiene-audit`, `lasr ws-observe` | `tests/test_phase5_engines.py`, `tests/test_v070_modules_mcp.py` | **SHIPPED** |
| Read-only IMAP/vault mailbox polling & OOB callback correlation | `src/lasr/imap_client.py`, `src/lasr/oob.py` | `lasr mailbox` / `poll_mailbox`, `oob_issue`, `oob_poll` | `tests/test_v071_upgrades.py`, `tests/test_phase5_engines.py` | **SHIPPED** |
| Active exploit payload generation & scope-checked exploit verification | `src/lasr/exploit_payloads.py`, `src/lasr/exploit_verifier.py` | `lasr exploit` / `exploit_payloads`, `exploit_verify` | `tests/test_v070_modules_mcp.py`, `tests/test_exploit_verifier.py`, `tests/test_v075_audit_fixes.py` | **SHIPPED** |
| Closed-loop OpenAPI schema audit with safe coverage-gap recipe execution | `src/lasr/schema_auditor.py`, `src/lasr/harness.py` | `lasr schema-audit` / `audit_schema` (`execute_recipes=true`) | `tests/test_v070_modules_mcp.py`, `tests/test_v074_active_loop_upgrades.py` | **SHIPPED** |
| Component/stack fingerprinting & offline/live OSV CVE advisory matching | `src/lasr/component_matcher.py`, `src/lasr/vulnintel.py` | `lasr match-components` / `match_components` | `tests/test_v074_active_loop_upgrades.py` | **SHIPPED** |
| Multi-host campaigns, batch intent seeding & live harness dashboard | `src/lasr/campaign.py`, `src/lasr/dashboard.py`, `src/lasr/harness.py` | `lasr campaign`, `lasr dashboard` (`/harness`) / `create_campaign`, `add_intents_batch` | `tests/test_campaign.py`, `tests/test_v072_ops_upgrades.py`, `tests/test_v074_active_loop_upgrades.py` | **SHIPPED** |

## Static Analysis, Projections, Governance & Reporting

| Capability | Source Module(s) | Entry Point (CLI / MCP) | Regression Test(s) | Status |
|---|---|---|---|---|
| Append-only hash-chained EventStore, claim leases, kill switch & deterministic finding gate | `src/lasr/store.py`, `src/lasr/leases.py`, `src/lasr/kill_switch.py`, `src/lasr/harness.py`, `src/lasr/verifier.py`, `src/lasr/hunt_advisor.py`, `src/lasr/fts5_index.py`, `src/lasr/git_memory.py` | `lasr harness mcp` (58 tools, 6 toolsets), `lasr harness plan`, `lasr memory`, `lasr kill-switch` | `tests/test_harness.py`, `tests/test_harness_hosts.py`, `tests/test_v075_audit_fixes.py`, `tests/test_v076_osm_upgrades.py`, `tests/test_field_retrospective_fixes.py`, `tests/test_fts5_and_git_memory.py` | **SHIPPED** |
| Cross-hunt redacted lessons memory & local 4-app access-control benchmark | `src/lasr/lessons.py`, `src/lasr/access_benchmark.py` | `lasr lessons`, `lasr benchmark-access` / `lessons` | `tests/test_v076_osm_upgrades.py` | **SHIPPED** |
| Auto OWASP/CWE/WSTG taxonomy & CVSS 3.1 enrichment + duplicate detection | `src/lasr/taxonomy.py`, `src/lasr/triage_gate.py`, `src/lasr/poc_packager.py`, `src/lasr/sarif_export.py` | `lasr poc-package`, `lasr harness export-report` / `record_finding`, `export_poc`, `export_report` | `tests/test_v072_ops_upgrades.py`, `tests/test_v074_active_loop_upgrades.py` | **SHIPPED** |
| Unified EventStore SiteMap, full-text evidence search, sanitized HAR 1.2 & lead correlation | `src/lasr/sitemap.py`, `src/lasr/evidence_search.py`, `src/lasr/lead_correlator.py` | `lasr harness sitemap`, `search-evidence`, `export-har`, `lasr correlate-leads` | `tests/test_v071_upgrades.py`, `tests/test_v072_ops_upgrades.py`, `tests/test_v073_blocker_fixes.py`, `tests/test_v074_active_loop_upgrades.py` | **SHIPPED** |
| Correlation-aware passive TTDA honeypot/tarpit quarantine & trap-repo scanner | `src/lasr/ttda_quarantine.py`, `src/lasr/ttda.py`, `src/lasr/honeyguard.py` | `lasr harness quarantine`, `lasr honeyguard` / integrated into `sitemap` & `add_intents_batch` | `tests/test_v074_active_loop_upgrades.py`, `tests/test_audit_round11_regressions.py` | **SHIPPED** |
| Multi-chunk JS/HTML hygiene analyzer with minified column tracking & SFCC route extraction | `src/lasr/js_analyzer.py` | `lasr js-audit` / `analyze_js` | `tests/test_js_analyzer.py`, `tests/test_v073_blocker_fixes.py` | **SHIPPED** |
| Multi-language source linter with cross-function & cross-file Python AST taint + SARIF 2.1.0 | `src/lasr/source_auditor.py` | `lasr source-audit` / `analyze_source` | `tests/test_v071_upgrades.py`, `tests/test_v074_active_loop_upgrades.py` | **SHIPPED** |
| Offline checksummed 1,015-item skill/knowledge packs (13 packs incl. SFCC/Demandware, Claude-BugHunter, Claude-Red, Trail of Bits & claude-bug-bounty) & live research fallback | `src/lasr/packs.py`, `src/lasr/research_scraper.py` | `lasr packs`, `lasr research` / `research_knowledge` | `tests/test_pack_catalog.py`, `tests/test_packs.py`, `tests/test_research_scraper.py`, `tests/test_v073_blocker_fixes.py` | **SHIPPED** |

## Honestly Partial / Unmeasured Capabilities

| Capability | Current Scope & Boundary | Source Module(s) | Status |
|---|---|---|---|
| Sec-ACE full leaderboard, Defense/CTF/Exploit families & baseline A/B ablations | Initial GHSA adapter and two-task smoke shipped; full comparative evaluation requires paid API benchmark runs | `src/lasr/sec_ace_adapter.py` | **PARTIAL** |
| Multi-language full type inference & cross-file CFG beyond Python AST & JS lexical taint | Python supports cross-file AST taint summaries and JS/TS supports intra-file lexical taint; Go/Rust/Java/C/C++/Ruby CodeGraph frontends remain lexical plus conservative resolution | `src/lasr/codegraph.py`, `src/lasr/source_auditor.py` | **PARTIAL** |
| Kernel-level egress enforcement & default-on HTTPS MITM recording | Loopback proxy supports opt-in HTTPS MITM recording (`mitm=True` / `LASR_PROXY_MITM=1` with `0o600` private keys) and Camoufox captures HTTPS XHR/fetch bodies natively; default proxy stays metadata-only and OS isolation uses `bwrap`/`docker` (`--sandbox-backend`) | `src/lasr/proxy.py`, `src/lasr/browser.py`, `src/lasr/runtime_security.py` | **PARTIAL** |
| Multi-hour recorded soak runs & crash recovery outside EventStore checkpoints | Bounded local soak harness runs in CI; multi-hour live soak logs are not yet recorded | `scripts/soak_lasr.py` | **PARTIAL** |
