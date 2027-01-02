from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .budget import BudgetLedger
from .cli_ux import (
    SUPPORTED_SHELLS,
    LasrArgumentParser,
    build_hunt_explain_plan,
    collect_pretty_sessions,
    format_hunt_explain,
    format_report_summary,
    format_sessions_pretty,
    format_status_pretty,
    generate_completion,
    run_doctor,
    write_private_text,
)
from .context import ContextCompiler
from .dashboard import ControlPlane, serve_dashboard
from .defensive import (build_defensive_pack, load_traffic_file,
                        write_defensive_pack)
from .output import terminal_safe
from .delivery import (CompletenessGate, build_delivery, build_report_draft,
                       render_markdown, render_report_draft, repair_delivery)
from .demo import run_demo
from .engine import HuntConfig, HuntEngine
from .home_tui import run_home_tui
from .identity import banner as identity_banner
from .llm import OpenAICompatibleProvider
from .local_agents import LOCAL_AGENT_NAMES
from .providers import (PRESETS, ProviderProfile, ProviderStore, fetch_models,
                        preset_defaults, resolve_fallback_provider,
                        resolve_hunt_providers, resolve_provider_for_role,
                        resolve_reviewer_enabled, resolve_reviewer_provider,
                        resolve_specialist_specs, resolve_worker_specs,
                        check_profile)
from .redaction import finalize_report_draft
from .report_export import export_finalized_report
from .reliability import DiskBudget
from .replay import replay_context
from .skills import (SkillError, SkillLibrary, SpecialistRegistry,
                     search_trace)
from .store import EventStore
from .team import TeamEngine
from .access_graph import add_access_graph_parser, cmd_access_graph
from .asset_skill_graph import add_asset_graph_parser, cmd_asset_graph
from .oob_server import add_oob_parser, cmd_oob
from .attack_catalog import add_attack_catalog_parser, cmd_attack_catalog
from .auth_verifier import add_auth_audit_parser, cmd_auth_audit
from .campaign import add_campaign_parser, cmd_campaign
from .concurrency_verifier import add_concurrency_parser, cmd_concurrency
from .differential_oracle import add_diff_oracle_parser, cmd_diff_oracle
from .edge_verifier import (
    add_edge_audit_parsers,
    cmd_cache_audit,
    cmd_graphql_audit,
)
from .js_analyzer import add_js_audit_parser, cmd_js_audit
from .git_memory import add_git_memory_subcommands, cmd_memory
from .lead_correlator import add_lead_correlator_parser, cmd_correlate_leads
from .poc_packager import add_poc_packager_parser, cmd_poc_package
from .probe_recipe import add_probe_recipe_parser, cmd_probe_recipe
from .schema_auditor import add_schema_audit_parser, cmd_schema_audit
from .source_auditor import add_source_audit_parser, cmd_source_audit
from .component_matcher import add_component_matcher_parser, cmd_match_components
from .kill_switch import add_kill_switch_subcommand, cmd_kill_switch
from .lessons import add_lessons_subcommand, cmd_lessons
from .write_restore_verifier import add_write_restore_subcommand, cmd_write_restore
from .access_benchmark import add_access_benchmark_subcommand, cmd_access_benchmark
from .web_compliance import add_compliance_audit_parser, cmd_compliance_audit
from .web_hygiene import add_hygiene_audit_parser, cmd_hygiene_audit
from .exploit_verifier import add_exploit_parser, cmd_exploit
from .protocol_transport import add_ws_observe_parser, cmd_ws_observe
from .research_scraper import add_research_parser, cmd_research
from .surface_diff import add_surface_diff_parser, cmd_surface_diff
from .traffic_replay import add_replay_matrix_parser, cmd_replay_matrix
from .workflow_verifier import add_workflow_parser, cmd_workflow
from .xss_gui import add_xss_gui_parser, cmd_xss_gui
from .harness_cli import add_harness_parser, cmd_harness
from .triage_gate import add_triage_parser, cmd_triage
from .xss_scan import (add_xss_eval_parser, add_xss_scan_parser,
                       cmd_xss_eval, cmd_xss_scan)
from .vault_cli import (add_imap_parser, add_vault_parser,
                        apply_program_defaults_to_hunt_args, cmd_imap,
                        cmd_vault)


def _add_hunt(sub: argparse._SubParsersAction) -> None:
    hunt = sub.add_parser(
        "hunt", help="run an autonomous hunt against an in-scope target",
        description="Autonomous security research loop. Scope is an explicit host "
                    "allowlist; every HTTP request carries the identification header. "
                    "LLM config comes from flags, legacy LASR_LLM_* env vars, or a "
                    "saved provider profile (run `lasr init`).",
        epilog=(
            "Examples:\n"
            "  lasr hunt --target http://127.0.0.1:8766 --goal \"Audit auth\"\n"
            "  lasr hunt --target https://app.test --scope *.app.test \\\n"
            "    --goal \"Check multi-tenant isolation\" --identities ids.json \\\n"
            "    --roe roe.json --approval-mode risk\n"
            "  lasr hunt --resume <RUN_ID> --max-rounds 6"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter)

    g_target = hunt.add_argument_group("Target & Scope")
    g_target.add_argument("--target", help="target URL; its host enters the scope allowlist")
    g_target.add_argument("--scope", action="append", default=[],
                          help="extra in-scope host or *.wildcard (repeatable, comma lists ok)")
    g_target.add_argument("--goal", help="hunt goal for the agent (required unless --resume)")
    g_target.add_argument("--resume", metavar="RUN_ID",
                          help="resume a prior run from the event store; goal/target/scope/"
                               "workspace/mode default to the prior run, budgets come from flags")
    g_target.add_argument("--program", default="",
                          help="load reusable bug bounty program profile from vault "
                               "(target, scope, headers, credentials, mailbox, pacing)")
    g_target.add_argument("--db", default="lasr.db", help="SQLite event/evidence database path")
    g_target.add_argument("--workspace", help="per-run workspace dir (default lasr-runs/<run_id>)")
    g_target.add_argument("--identify", default="X-Bug-Bounty: Ini-Amin",
                          help="identification header always sent, 'Name: value'")
    g_target.add_argument("--auto-recon", action="store_true",
                          help="run deterministic baseline surface recon bootstrap before planner round 1")
    g_target.add_argument("--status-file", help="live status JSON path (team mode; "
                          "default <workspace>/lasr-status.json)")
    g_target.add_argument("--explain", "--dry-run", dest="explain",
                          action="store_true",
                          help="validate target, scope, policy, RoE, and provider resolution "
                               "offline without network/LLM calls and print the execution plan")
    g_target.add_argument("--explain-json", action="store_true",
                          help="emit the offline --explain execution plan as JSON")

    g_llm = hunt.add_argument_group("LLM, Team & Reviewer")
    g_llm.add_argument("--mode", choices=["team", "single"], default=None,
                       help="team = planner/worker split (default); single = v1 loop")
    g_llm.add_argument("--workers", type=int, default=2, help="parallel workers in team mode")
    g_llm.add_argument("--max-rounds", type=int, default=10, help="planner rounds in team mode")
    g_llm.add_argument("--provider", help="saved provider profile for both roles")
    g_llm.add_argument("--planner-provider", help="saved provider profile for the planner")
    g_llm.add_argument("--worker-provider", help="saved provider profile for workers")
    g_llm.add_argument("--model", help="LLM model (default LASR_LLM_MODEL or profile model)")
    g_llm.add_argument("--planner-model",
                       help="planner model (default LASR_PLANNER_MODEL, then --model/LASR_LLM_MODEL)")
    g_llm.add_argument("--worker-model",
                       help="worker model (default LASR_WORKER_MODEL, then --model/LASR_LLM_MODEL)")
    g_llm.add_argument("--reviewer-provider",
                       help="saved provider profile for the reviewer (default: worker provider)")
    g_llm.add_argument("--reviewer-model",
                       help="reviewer model (default LASR_REVIEWER_MODEL, then worker model)")
    g_llm.add_argument("--no-reviewer", action="store_true",
                       help="skip the adversarial reviewer/falsification pass")
    g_llm.add_argument("--reviewer-max-calls", type=int, default=4,
                       help="cap reviewer LLM calls per run")
    g_llm.add_argument("--reviewer-batch-size", type=int, default=10,
                       help="findings per reviewer call")
    g_llm.add_argument("--base-url", help="OpenAI-compatible base URL (default LASR_LLM_BASE_URL)")
    g_llm.add_argument("--local-agent", choices=list(LOCAL_AGENT_NAMES), default=None,
                       help="use an already-authenticated local agent CLI as the LLM "
                            "backend (or LASR_LOCAL_AGENT); needs no LASR API key")
    g_llm.add_argument("--local-agent-model", default=None,
                       help="optional model id passed to the local agent CLI "
                            "(or LASR_LOCAL_AGENT_MODEL)")
    g_llm.add_argument("--llm-timeout", type=float, help="per-call LLM timeout seconds (default 120)")
    g_llm.add_argument("--settlement", action=argparse.BooleanOptionalAction,
                       default=True,
                       help="one bounded final summary turn after an unclean stop")
    g_llm.add_argument("--provider-max-concurrency", type=int, default=4,
                       help="max concurrent provider calls per role (0 disables the cap)")
    g_llm.add_argument("--provider-max-rpm", type=float, default=0.0,
                       help="max provider calls per minute (0 disables the client-side limiter)")
    g_llm.add_argument("--circuit-failure-threshold", type=int, default=3,
                       help="consecutive provider failures before the circuit opens")
    g_llm.add_argument("--circuit-cooldown", type=float, default=30.0,
                       help="seconds before a half-open provider probe")
    g_llm.add_argument("--fallback-provider",
                       help="saved provider profile used when the primary circuit opens")
    g_llm.add_argument("--fallback-model", help="fallback model override")
    g_llm.add_argument("--fallback-base-url",
                       help="fallback OpenAI-compatible base URL (or LASR_FALLBACK_BASE_URL)")

    g_safety = hunt.add_argument_group("Safety, Policy & Approvals")
    g_safety.add_argument("--approval-mode", choices=["auto", "ask", "block", "allow", "risk"],
                          default="auto",
                          help="medium/high-risk tool approval: auto (ask on production "
                               "when an approver exists), ask, block, allow "
                               "(loopback only; rejected for production targets), "
                               "or risk (auto-approve read-only in-scope tools; ask "
                               "only for state-changing/shell-write/credential actions)")
    g_safety.add_argument("--approval-judge",
                          action=argparse.BooleanOptionalAction, default=None,
                          help="opt-in LLM judge approver inside the existing "
                               "approval gate (default off, or LASR_APPROVAL_JUDGE)")
    g_safety.add_argument("--interactive-approval", action="store_true",
                          help="prompt [y/n] inline on stderr/stdin in a TTY "
                               "instead of waiting on the out-of-band control queue")
    g_safety.add_argument("--approval-timeout", type=float, default=30.0,
                          help="seconds to wait for approval; timeout always blocks")
    g_safety.add_argument("--kill-switch", help="path to a kill switch file; while it "
                          "exists every tool call is denied")
    g_safety.add_argument("--policy",
                          help="operator JSON policy file (mode 600) for HTTP/tool "
                               "rules, request caps, canary overrides, and program "
                               "pacing guidelines (default LASR_POLICY)")
    g_safety.add_argument("--roe",
                          help="rules of engagement JSON contract (fail-closed scope, "
                               "method, path, tool, and approval constraints)")
    g_safety.add_argument("--policy-bundle",
                          help="signed policy/RoE bundle JSON; verified with "
                               "LASR_BUNDLE_ED25519_PUBKEY or LASR_BUNDLE_HMAC_KEY "
                               "before any tool call")
    g_safety.add_argument("--opplan",
                          help="OPPLAN JSON DAG file executed through the runtime "
                               "gate before planner rounds (team mode)")
    g_safety.add_argument("--control-dir",
                          help="operator control queue directory for approvals and "
                               "steering (default <db>.control)")
    g_safety.add_argument("--never-list",
                          help="custom never-list file (paths, commands, hosts); "
                               "built-in defaults always stay active")
    g_safety.add_argument("--sandbox-limits",
                          help="JSON sandbox limits file (CPU, memory, file size, "
                               "open files, processes, output cap)")
    g_safety.add_argument("--sandbox-backend", choices=["none", "auto", "bwrap", "docker"],
                          default=None,
                          help="optional OS sandbox for shell/codemode (auto default; "
                               "auto uses bubblewrap when available; bwrap requests it; "
                               "docker uses an ephemeral container; falls back honestly; "
                               "default LASR_SANDBOX)")
    g_safety.add_argument("--sandbox-image",
                          help="container image for --sandbox-backend docker "
                               "(default LASR_SANDBOX_IMAGE or python:3.12-slim)")
    g_safety.add_argument("--no-ttda", action="store_true",
                          help="disable the default-in-hunt TTDA policy guard")
    g_safety.add_argument("--ttda-policy",
                          help="TTDA policy JSON override (default built-in policy)")
    g_safety.add_argument("--disposable-writes", action="store_true",
                          help="route write_file through an explicit disposable "
                               "workspace guard inside the run workspace")
    g_safety.add_argument("--ttda-target-id",
                          help="TTDA target id override (default target URL)")

    g_pacing = hunt.add_argument_group("Pacing, Rate Limits & WAF")
    g_pacing.add_argument("--program-name", default="",
                          help="program name shown in role prompts and runtime summary")
    g_pacing.add_argument("--scanner-allowed", action=argparse.BooleanOptionalAction,
                          default=None,
                          help="program allows scanners; false forces low-and-slow pacing")
    g_pacing.add_argument("--automation-allowed", action=argparse.BooleanOptionalAction,
                          default=None,
                          help="program allows automation; false forces low-and-slow pacing")
    g_pacing.add_argument("--max-rps", type=float, default=None,
                          help="per-host request rate cap (0 disables the fixed cap; "
                               "default dynamic 10 req/s)")
    g_pacing.add_argument("--burst", type=int, default=None,
                          help="per-host token bucket burst size (default 5)")
    g_pacing.add_argument("--max-concurrency", type=int, default=None,
                          help="max concurrent requests per host (default 1)")
    g_pacing.add_argument("--min-delay-ms", type=float, default=None,
                          help="minimum delay between request starts per host in ms")
    g_pacing.add_argument("--max-retries", type=int, default=None,
                          help="retries on HTTP 429/503 (default 3)")
    g_pacing.add_argument("--backoff-base", type=float, default=None,
                          help="exponential backoff base seconds for 429/503 (default 1)")
    g_pacing.add_argument("--backoff-max", type=float, default=None,
                          help="exponential backoff cap seconds (default 30)")
    g_pacing.add_argument("--block-threshold", type=int, default=None,
                          help="consecutive 403/429/503/WAF responses before pausing "
                               "a host (default 3; 0 disables)")
    g_pacing.add_argument("--pause-on-block", action=argparse.BooleanOptionalAction,
                          default=None,
                          help="pause a host after block_threshold blocks and notify "
                               "the operator (default on)")
    g_pacing.add_argument("--pause-seconds", type=float, default=None,
                          help="seconds to pause a blocked host (default 30)")
    g_pacing.add_argument("--dedupe-window", type=float, default=None,
                          help="dedupe identical GET/HEAD requests within this many "
                               "seconds (default 0 = off)")
    g_pacing.add_argument("--program-guidelines", default="",
                          help="free-text program rules included in every role prompt")
    g_pacing.add_argument("--program-notes", default="",
                          help="free-text operator notes included in every role prompt")

    g_budget = hunt.add_argument_group("Budgets, Attention & Frontier")
    g_budget.add_argument("--max-steps", type=int, default=50,
                          help="single mode: total steps; team mode: steps per intent")
    g_budget.add_argument("--max-llm-calls", type=int)
    g_budget.add_argument("--max-tool-calls", type=int, default=200)
    g_budget.add_argument("--max-tool-calls-per-intent", type=int, default=25,
                          help="team mode: tool calls one worker may spend on one intent "
                               "before it must wrap up and report back")
    g_budget.add_argument("--max-llm-calls-per-intent", type=int, default=None,
                          help="team mode: LLM calls one worker may spend on one intent")
    g_budget.add_argument("--max-tokens-per-intent", type=int, default=None,
                          help="team mode: input+output token cap for one intent")
    g_budget.add_argument("--max-seconds-per-intent", type=float, default=None,
                          help="per-intent wall-clock budget seconds")
    g_budget.add_argument("--max-tokens", type=int, default=None,
                          help="engagement-wide token budget")
    g_budget.add_argument("--max-cost-usd", type=float,
                          help="objective USD budget for LLM usage, reserved before each call")
    g_budget.add_argument("--max-cost-usd-per-intent", type=float, default=None,
                          help="team mode: estimated USD cap for one intent")
    g_budget.add_argument("--prices-file",
                          help="JSON model price table (default LASR_PRICES_FILE or builtin)")
    g_budget.add_argument("--provider-budgets", default="",
                          help="JSON mapping of model/provider name to scoped limits "
                               "(max_requests, max_tokens, max_seconds, max_cost_usd)")
    g_budget.add_argument("--max-browser-tabs", type=int, default=8,
                          help="cap on open tabs in the one shared Camoufox browser")
    g_budget.add_argument("--timeout", type=float, default=1800.0, help="wall-clock budget seconds")
    g_budget.add_argument("--host-attention",
                          action=argparse.BooleanOptionalAction, default=None,
                          help="per-host attention budget and starvation guard "
                               "(default on; --no-host-attention disables)")
    g_budget.add_argument("--attention-max-share", type=float, default=0.75,
                          help="maximum share of run attention one host may use "
                               "while other hosts are starving (default 0.75)")
    g_budget.add_argument("--attention-min-checks", type=int, default=2,
                          help="minimum checks per concrete host before conclude "
                               "(default 2)")
    g_budget.add_argument("--launch-group-size", type=int, default=4,
                          help="recommended launch group size 3-5 hosts "
                               "(default 4)")
    g_budget.add_argument("--max-intents", type=int, default=64,
                          help="team mode: total admitted intents cap")
    g_budget.add_argument("--max-intents-per-round", type=int, default=8,
                          help="team mode: admitted intents cap per planner round")
    g_budget.add_argument("--require-intent-reason", action=argparse.BooleanOptionalAction,
                          default=True,
                          help="team mode: require a reason on every add_intent (default on)")
    g_budget.add_argument("--loop-guard-repeats", type=int, default=3,
                          help="team mode: identical tool call/error repeats before a loop guard fires")
    g_budget.add_argument("--max-no-progress-rounds", type=int, default=2,
                          help="team mode: consecutive rounds with no new facts/findings before stopping")
    g_budget.add_argument("--frontier-limit", type=int, default=10,
                          help="team mode: top blind-spot frontier cells shown in snapshots")
    g_budget.add_argument("--frontier-gate-conclude", action=argparse.BooleanOptionalAction,
                          default=True,
                          help="team mode: veto first planner conclude while frontier open (default on)")
    g_budget.add_argument("--max-rabbit-hole-calls", type=int, default=0,
                          help="team mode: probing tool calls without a write-back "
                               "(add_note/record_finding) before further probing is "
                               "blocked (0 disables)")
    g_budget.add_argument("--max-workspace-bytes", type=int, default=256 * 1024 * 1024,
                          help="workspace disk budget in bytes (0 disables)")
    g_budget.add_argument("--max-db-bytes", type=int, default=512 * 1024 * 1024,
                          help="SQLite database disk budget in bytes (0 disables)")
    g_budget.add_argument("--max-spill-files", type=int, default=200,
                          help="keep at most this many spill files per workspace (0 disables the cap)")
    g_budget.add_argument("--min-free-disk-bytes", type=int, default=0,
                          help="degrade when free disk space falls below this")

    g_analysis = hunt.add_argument_group("Analysis, Codegraph & Skills")
    g_analysis.add_argument("--codemode", choices=["on", "off"], default=None,
                            help="execute_code tool for workers (default on, "
                                 "or LASR_CODEMODE env; off is the baseline)")
    g_analysis.add_argument("--codemode-max-inner-calls", type=int, default=50,
                            help="cap on inner tool calls per execute_code script")
    g_analysis.add_argument("--tool-rag", action=argparse.BooleanOptionalAction,
                            default=None,
                            help="opt-in BM25 re-ranking of worker tool schemas per "
                                 "intent (default off, or LASR_TOOL_RAG env)")
    g_analysis.add_argument("--tool-rag-limit", type=int, default=16,
                            help="maximum ranked worker tool schemas before mandatory "
                                 "tools are added (default 16)")
    g_analysis.add_argument("--skills-dir",
                            help="custom skill playbooks and specialists directory "
                                 "(default LASR_SKILLS_DIR or ~/.config/lasr/skills)")
    g_analysis.add_argument("--source-index",
                            help="JSON manifest or SQLite pack of pinned reference "
                                 "sources for fetch_source (default bundled curated "
                                 "index, or LASR_SOURCE_INDEX)")
    g_analysis.add_argument("--no-source-index", action="store_true",
                            help="disable the bundled curated source index and fetch_source routing")
    g_analysis.add_argument("--code-repo",
                            help="read-only local Git repository to index into the "
                                 "CodeGraph for graph-aware prompt context "
                                 "(default LASR_CODE_REPO)")
    g_analysis.add_argument("--no-codegraph", action="store_true",
                            help="disable CodeGraph indexing even when --code-repo is set")
    g_analysis.add_argument("--codegraph-limit", type=int, default=20,
                            help="maximum CodeGraph items selected per role prompt (default 20)")
    g_analysis.add_argument("--tokenizer", default=None,
                            help="tokenizer selection: char/4-approx (default), auto, "
                                 "tiktoken:<model|encoding>, or transformers:<model>")

    g_net = hunt.add_argument_group("Network, Identities & Vault")
    g_net.add_argument("--identities",
                       help="operator JSON identity config (headers/cookies per "
                            "identity, mode 600) for http_request(identity=...) "
                            "and identity_diff (default LASR_IDENTITIES)")
    g_net.add_argument("--vault", dest="vault_path", default=None,
                       help="out-of-repo mode-600 vault path (default ~/.config/lasr/vault.json)")
    g_net.add_argument("--header", dest="headers", action="append", default=[],
                       help="extra mandatory program header 'Name: Value' (repeatable)")
    g_net.add_argument("--secret-header", dest="secret_headers", action="append",
                       default=[],
                       help="extra secret program header 'Name: Value' (masked in logs/reports)")
    g_net.add_argument("--creds", default="",
                       help="comma-separated opt-in vault credential names for this hunt")
    g_net.add_argument("--mailbox", default="",
                       help="named read-only IMAP mailbox from vault")
    g_net.add_argument("--oob-base",
                       help="operator-controlled out-of-band callback base URL "
                            "for oob_issue/oob_poll (default LASR_OOB_BASE)")
    g_net.add_argument("--record-proxy", action="store_true",
                       help="start a loopback traffic-recording proxy and route "
                            "tool HTTP/shell traffic through it")
    g_net.add_argument("--proxy-port", type=int, default=0,
                       help="loopback port for the recording proxy (0 = ephemeral)")
    g_net.add_argument("--proxy-pool", default=None,
                       help="comma-separated proxy URLs or region=URL entries "
                            "for sticky identity/host rotation (default LASR_PROXY_POOL)")
    g_net.add_argument("--proxy-file", default=None,
                       help="JSON or line-based proxy pool config file "
                            "(default LASR_PROXY_FILE)")


def resolve_role_models(args: argparse.Namespace) -> tuple[str, str]:
    """Planner/worker model routing: role flag > role env > --model > LASR_LLM_MODEL."""
    base = args.model or os.environ.get("LASR_LLM_MODEL", "")
    planner = args.planner_model or os.environ.get("LASR_PLANNER_MODEL") or base
    worker = args.worker_model or os.environ.get("LASR_WORKER_MODEL") or base
    return planner, worker


def resolve_reviewer_model(args: argparse.Namespace, worker_model: str) -> str:
    """Reviewer model routing: --reviewer-model > LASR_REVIEWER_MODEL > worker model."""
    return (getattr(args, "reviewer_model", None)
            or os.environ.get("LASR_REVIEWER_MODEL") or worker_model)

def _provider_from_spec(spec, timeout: float | None):
    effective_timeout = timeout if timeout is not None else float(
        os.environ.get("LASR_LLM_TIMEOUT", "120"))
    if getattr(spec, "protocol", "openai") == "local_cli" or str(
            getattr(spec, "base_url", "")).startswith("local://"):
        from .local_agents import LocalAgentProvider
        return LocalAgentProvider(
            agent=str(spec.base_url).split("://", 1)[-1],
            model=spec.model, timeout=effective_timeout)
    return OpenAICompatibleProvider(
        model=spec.model, base_url=spec.base_url, api_key=spec.api_key,
        timeout=effective_timeout,
        reasoning_effort=spec.reasoning_effort or None,
        profile_name=getattr(spec, "profile_name", ""))


def _add_provider(sub: argparse._SubParsersAction) -> None:
    provider = sub.add_parser("provider", help="manage reusable provider profiles")
    psub = provider.add_subparsers(dest="provider_command", required=True)

    add = psub.add_parser("add", help="add or update a provider profile")
    add.add_argument("name", nargs="?")
    add.add_argument("--preset", choices=sorted(PRESETS))
    add.add_argument("--base-url")
    add.add_argument("--protocol", default="openai")
    add.add_argument("--api-key-env", help="environment variable holding the API key")
    add.add_argument("--api-key", help="store the API key in the profile file (mode 600)")
    add.add_argument("--model")
    add.add_argument("--planner-model")
    add.add_argument("--worker-model")
    add.add_argument("--reviewer-model")
    add.add_argument("--reasoning-effort")
    add.add_argument("--default", action="store_true")
    add.add_argument("--no-fetch", action="store_true", help="do not call GET /models")

    lst = psub.add_parser("list", help="list saved provider profiles")
    lst.add_argument("--json", action="store_true")

    show = psub.add_parser("show", help="show one profile without its key")
    show.add_argument("name")

    test = psub.add_parser("test", help="test a profile with GET /models")
    test.add_argument("name")

    use = psub.add_parser("use", help="set the default provider profile")
    use.add_argument("name")

    remove = psub.add_parser("remove", help="remove a provider profile")
    remove.add_argument("name")

    local = psub.add_parser(
        "local", help="list installed agent CLIs usable as an LLM backend")
    local.add_argument("--json", action="store_true")


def _prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"{label}{suffix}: ").strip()
    except EOFError:
        answer = ""
    return answer or default


def _choose_model(models: list[str], default: str = "") -> str:
    if not models:
        return default
    print("Available models:")
    for index, model in enumerate(models, 1):
        print(f"  {index}. {terminal_safe(model)}")
    if not sys.stdin.isatty():
        return default or models[0]
    answer = _prompt("Choose model number or name", default or "1")
    if answer.isdigit() and 1 <= int(answer) <= len(models):
        return models[int(answer) - 1]
    return answer


def _key_for_profile(profile: ProviderProfile) -> str:
    return profile.resolve_api_key()


def _cmd_provider(args: argparse.Namespace) -> None:
    store = ProviderStore()
    if args.provider_command == "list":
        profiles = store.profiles()
        default = store.default_name()
        rows = []
        for name in sorted(profiles):
            public = profiles[name].public_dict()
            public["default"] = name == default
            rows.append(public)
        if args.json:
            print(json.dumps(rows, indent=2))
            return
        if not rows:
            print("No provider profiles. Run `lasr init` or `lasr provider add`.")
            return
        for row in rows:
            marker = "*" if row["default"] else " "
            print(f"{marker} {row['name']}: {row['base_url']} model={row['model'] or '-'} "
                  f"key={row['key_source']}")
        return
    if args.provider_command == "show":
        profile = store.get(args.name)
        if profile is None:
            print(f"lasr provider: unknown profile {args.name!r}", file=sys.stderr)
            raise SystemExit(2)
        print(json.dumps(profile.public_dict(), indent=2))
        return
    if args.provider_command == "test":
        profile = store.get(args.name)
        if profile is None:
            print(f"lasr provider: unknown profile {args.name!r}", file=sys.stderr)
            raise SystemExit(2)
        result = check_profile(profile)
        print(json.dumps(result, indent=2))
        if not result["ok"]:
            raise SystemExit(1)
        return
    if args.provider_command == "use":
        try:
            store.set_default(args.name)
        except ValueError as exc:
            print(f"lasr provider: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(f"Default provider profile: {args.name}")
        return
    if args.provider_command == "remove":
        if not store.remove(args.name):
            print(f"lasr provider: unknown profile {args.name!r}", file=sys.stderr)
            raise SystemExit(2)
        print(f"Removed provider profile: {args.name}")
        return
    if args.provider_command == "add":
        _provider_add(args, store)
        return
    if args.provider_command == "local":
        from .local_agents import detect_local_agents
        rows = detect_local_agents()
        if getattr(args, "json", False):
            print(json.dumps(rows, indent=2))
            return
        for row in rows:
            state = row["path"] or "(not found)"
            print(f"{row['agent']}: {state} ({row['binary']})")
        return


def _provider_add(args: argparse.Namespace, store: ProviderStore) -> None:
    interactive = sys.stdin.isatty()
    preset = args.preset
    if not preset and interactive and not args.base_url:
        print("Presets: " + ", ".join(sorted(PRESETS)))
        preset = _prompt("Preset", "ollama")
    preset_data = preset_defaults(preset) if preset else {}
    name = args.name or (preset if preset and preset != "custom" else "")
    if not name:
        name = _prompt("Profile name", "default") if interactive else "default"
    base_url = args.base_url or preset_data.get("base_url", "")
    if not base_url:
        base_url = _prompt("Base URL", "http://127.0.0.1:11434/v1") if interactive else ""
    if not base_url:
        raise SystemExit("lasr provider add: --base-url is required")
    api_key_env = args.api_key_env or ""
    api_key = args.api_key or ""
    if not api_key_env and not api_key and interactive:
        choice = _prompt("API key env var name (blank to store key, '-' for none)")
        if choice == "-":
            pass
        elif choice:
            api_key_env = choice
        else:
            api_key = getpass.getpass("API key (input hidden): ").strip()
    profile = ProviderProfile(
        name=name, base_url=base_url, protocol=args.protocol,
        model=args.model or "", planner_model=args.planner_model or "",
        worker_model=args.worker_model or "",
        reviewer_model=args.reviewer_model or "", api_key_env=api_key_env,
        api_key=api_key, reasoning_effort=args.reasoning_effort or "",
        preset=preset or "")
    key = _key_for_profile(profile)
    models: list[str] = []
    if not args.no_fetch:
        try:
            models = fetch_models(base_url, key)
        except ValueError as exc:
            if not profile.model:
                if interactive:
                    print(f"Model list unavailable: {exc}")
                    profile.model = _prompt("Model name")
                else:
                    print(f"lasr provider add: {exc}", file=sys.stderr)
                    raise SystemExit(2) from exc
            else:
                print(f"Model list unavailable: {exc}")
    if not profile.model:
        profile.model = _choose_model(models)
    if not profile.model:
        print("lasr provider add: a model is required (--model)", file=sys.stderr)
        raise SystemExit(2)
    store.add(profile, make_default=args.default)
    print(json.dumps(profile.public_dict(), indent=2))


def _cmd_init(args: argparse.Namespace) -> None:
    store = ProviderStore()
    interactive = sys.stdin.isatty()
    preset = args.preset
    if not preset and not args.base_url:
        if interactive:
            print("LASR setup. Choose a gateway preset:")
            for key in sorted(PRESETS):
                print(f"  - {key}: {PRESETS[key]['label']} ({PRESETS[key]['base_url']})")
            preset = _prompt("Preset", "ollama")
        else:
            preset = "ollama"
    preset_data = preset_defaults(preset) if preset else {}
    name = args.name or (preset if preset and preset != "custom" else "default")
    base_url = args.base_url or preset_data.get("base_url", "")
    if not base_url:
        base_url = _prompt("Base URL", "http://127.0.0.1:11434/v1") if interactive else ""
    if not base_url:
        raise SystemExit("lasr init: --base-url is required")
    api_key_env = args.api_key_env or ""
    api_key = args.api_key or ""
    if not api_key_env and not api_key and interactive:
        choice = _prompt("API key env var name (blank to store key, '-' for none)")
        if choice == "-":
            pass
        elif choice:
            api_key_env = choice
        else:
            api_key = getpass.getpass("API key (input hidden): ").strip()
    profile = ProviderProfile(
        name=name, base_url=base_url, protocol="openai",
        model=args.model or "", planner_model=args.planner_model or "",
        worker_model=args.worker_model or "",
        reviewer_model=args.reviewer_model or "", api_key_env=api_key_env,
        api_key=api_key, reasoning_effort=args.reasoning_effort or "",
        preset=preset or "")
    key = _key_for_profile(profile)
    models: list[str] = []
    try:
        models = fetch_models(base_url, key)
    except ValueError as exc:
        if not profile.model:
            if interactive:
                print(f"Model list unavailable: {exc}")
                profile.model = _prompt("Model name")
            else:
                print(f"lasr init: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
        else:
            print(f"Model list unavailable: {exc}")
    if not profile.model:
        profile.model = _choose_model(models)
    if not profile.model:
        print("lasr init: a model is required (--model)", file=sys.stderr)
        raise SystemExit(2)
    store.add(profile, make_default=True)
    print("Saved provider profile (key is not printed):")
    print(json.dumps(profile.public_dict(), indent=2))
    print("\nNext steps:")
    print("  1. Try the offline safety demo (no API key, no network): lasr safety-demo")
    print("  2. Start the safety lab in another terminal: lasr safety-lab --port 8766")
    print(f"  3. Run your first hunt: lasr hunt --provider {profile.name} "
          "--target http://127.0.0.1:8766 --goal \"Recon the safety lab and record one fact\"")
    print("  4. Watch a live hunt: lasr dashboard --db lasr.db")
    if args.smoke:
        from .local_lab import run_offline_hunt
        result = run_offline_hunt()
        print("\nOffline smoke hunt finished:")
        print(json.dumps(result, indent=2))


def _add_init(sub: argparse._SubParsersAction) -> None:
    init = sub.add_parser("init", help="interactive provider setup wizard")
    init.add_argument("--name", help="profile name (default: preset name)")
    init.add_argument("--preset", choices=sorted(PRESETS))
    init.add_argument("--base-url")
    init.add_argument("--api-key-env")
    init.add_argument("--api-key")
    init.add_argument("--model")
    init.add_argument("--planner-model")
    init.add_argument("--worker-model")
    init.add_argument("--reviewer-model")
    init.add_argument("--reasoning-effort")
    init.add_argument("--smoke", action="store_true",
                      help="run an offline scripted hunt against a local lab after setup")


def _add_scope(sub: argparse._SubParsersAction) -> None:
    scope = sub.add_parser(
        "scope", help="inspect or approve discovered hosts in a run database")
    ssub = scope.add_subparsers(dest="scope_command", required=True)
    lst = ssub.add_parser("list", help="list approved, discovered, and pending hosts")
    lst.add_argument("--db", default="lasr.db", help="SQLite event database path")
    lst.add_argument("--json", action="store_true")
    approve = ssub.add_parser("approve", help="approve a discovered host with a reason")
    approve.add_argument("host")
    approve.add_argument("--reason", required=True)
    approve.add_argument("--db", default="lasr.db", help="SQLite event database path")
    approve.add_argument("--by", default="operator")


def _add_blackboard(sub: argparse._SubParsersAction) -> None:
    blackboard = sub.add_parser(
        "blackboard",
        help="list typed blackboard entries (facts, hints, reasons, notes) from a run database")
    blackboard.add_argument("--db", default="lasr.db", help="SQLite event database path")
    blackboard.add_argument("--run-id", help="run id (default: latest hunt run in the database)")
    blackboard.add_argument("--kind", choices=["fact", "hint", "reason", "note"],
                            help="filter by entry kind")
    blackboard.add_argument("--json", action="store_true")

def _cmd_blackboard(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        events = store.list_events(limit=100_000)
    finally:
        store.close()
    event_kinds = {"hunt.fact": "fact", "hunt.hint": "hint",
                   "hunt.reason": "reason", "hunt.note": "note"}
    run_id = args.run_id
    if not run_id:
        for event in reversed(events):
            if event.event_type == "hunt.started" and event.payload.get("run_id"):
                run_id = event.payload["run_id"]
                break
        if not run_id:
            for event in reversed(events):
                if event.payload.get("run_id"):
                    run_id = event.payload["run_id"]
                    break
    entries = []
    for event in events:
        kind = event_kinds.get(event.event_type)
        if kind is None:
            continue
        if run_id and event.payload.get("run_id") != run_id:
            continue
        if args.kind and kind != args.kind:
            continue
        entries.append({"seq": event.seq, "event_type": event.event_type,
                        **event.payload})
    if args.json:
        print(json.dumps({"run_id": run_id, "entries": entries}, indent=2))
        return
    if not entries:
        print("No blackboard entries found.")
        return
    for entry in entries:
        kind = event_kinds[entry["event_type"]]
        text = entry.get("text", "")
        extra = ""
        if kind == "fact":
            extra = f" [{entry.get('source', '')}/{entry.get('confidence', '')}]"
            if entry.get("evidence_sha256"):
                extra += f" sha256={entry['evidence_sha256'][:12]}"
        elif kind == "hint":
            extra = f" [origin={entry.get('origin', '')}]"
        print(terminal_safe(
            f"{kind:6} {entry.get('id', '')} {text}{extra}"))

def _add_coverage(sub: argparse._SubParsersAction) -> None:
    coverage = sub.add_parser(
        "coverage",
        help="show the asset/exploration graphs and coverage matrix for a hunt run")
    coverage.add_argument("--db", default="lasr.db", help="SQLite event database path")
    coverage.add_argument("--run-id", help="run id (default: latest hunt run in the database)")
    coverage.add_argument("--json", action="store_true",
                          help="emit summary, matrix, graphs, and links as JSON")
    coverage.add_argument("--max-rows", type=int, default=40,
                          help="maximum matrix rows to print in text mode")

def _cmd_coverage(args: argparse.Namespace) -> None:
    from .coverage import analyze_hunt, format_matrix

    store = EventStore(args.db)
    try:
        events = store.list_events(limit=1_000_000)
        analysis = analyze_hunt(store, run_id=args.run_id, events=events)
    finally:
        store.close()
    if args.json:
        print(json.dumps(analysis.to_dict(), indent=2))
        return
    summary = analysis.summary
    matrix = summary["matrix"]
    assets = summary["assets"]
    exploration = summary["exploration"]
    print(f"Run: {analysis.run_id or '(none)'}")
    print(f"Coverage: {matrix['covered']}/{matrix['cells']} cells "
          f"({matrix['coverage_ratio'] * 100:.1f}%)")
    print(f"Assets: {assets['hosts']} hosts, {assets['endpoints']} endpoints, "
          f"{assets['parameters']} parameters, {assets['files']} files, "
          f"{assets['findings']} findings, {assets['evidence']} evidence blobs")
    print(f"Exploration: {exploration['intents']} intents, "
          f"{exploration['tool_calls']} tool calls, {exploration['facts']} facts, "
          f"{exploration['hints']} hints, {exploration['reasons']} reasons, "
          f"{exploration['denied_requests']} denied requests")
    if not analysis.matrix.rows:
        print("No assets observed yet.")
        return
    print(format_matrix(analysis, max_rows=max(1, args.max_rows)))

def _add_threat_model(sub: argparse._SubParsersAction) -> None:
    threat = sub.add_parser(
        "threat-model",
        help="derive a deterministic STRIDE threat model and test-object "
             "registry from a run's event ledger")
    threat.add_argument("--db", default="lasr.db", help="SQLite event database path")
    threat.add_argument("--run-id", help="run id (default: latest hunt run)")
    threat.add_argument("--objects",
                        help="optional operator JSON list of test objects")
    threat.add_argument("--json", action="store_true",
                        help="emit the full report as JSON")
    threat.add_argument("--max-items", type=int, default=200,
                        help="maximum threats, objects, and gaps (default 200)")

def _cmd_threat_model(args: argparse.Namespace) -> None:
    from .threat_model import build_threat_model, render_threat_model
    store = EventStore(args.db)
    try:
        objects = None
        if args.objects:
            objects = json.loads(Path(args.objects).read_text(encoding="utf-8"))
        report = build_threat_model(
            store, args.run_id, objects=objects, max_items=args.max_items)
    except (OSError, ValueError) as exc:
        print(f"lasr threat-model: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    finally:
        store.close()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_threat_model(report))

def _cmd_bundle(args: argparse.Namespace) -> int:
    from .bundles import (BundleError, load_bundle, sign_bundle,
                          verify_bundle, verify_bundle_payload, write_bundle)
    try:
        if args.bundle_command == "sign":
            if not args.policy and not args.roe:
                raise BundleError("pass --policy and/or --roe")
            payload: dict[str, Any] = {}
            if args.policy:
                payload["policy"] = json.loads(
                    Path(args.policy).read_text(encoding="utf-8"))
            if args.roe:
                payload["roe"] = json.loads(
                    Path(args.roe).read_text(encoding="utf-8"))
            meta = json.loads(args.meta) if args.meta else {}
            hmac_key = (os.environ.get(args.hmac_key_env or "")
                        if args.hmac_key_env
                        else (None if args.ed25519_key
                              else os.environ.get("LASR_BUNDLE_HMAC_KEY")))
            bundle = sign_bundle(
                payload, ed25519_private_key=args.ed25519_key,
                hmac_key=hmac_key, meta=meta)
            verify_bundle_payload(payload)
            write_bundle(bundle, args.out, force=args.force)
            print(f"bundle signed: {args.out} "
                  f"(algorithm={bundle['signature']['algorithm']})")
            return 0
        hmac_key = (os.environ.get(args.hmac_key_env or "")
                    if args.hmac_key_env else os.environ.get("LASR_BUNDLE_HMAC_KEY"))
        report = verify_bundle(
            load_bundle(args.path),
            ed25519_public_key=args.ed25519_pubkey
            or os.environ.get("LASR_BUNDLE_ED25519_PUBKEY") or None,
            hmac_key=hmac_key)
        if report["valid"]:
            try:
                verify_bundle_payload(report["payload"])
            except (BundleError, ValueError) as exc:
                report = {**report, "valid": False,
                          "reasons": [*report["reasons"], f"invalid_payload: {exc}"],
                          "payload": None}
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        elif report["valid"]:
            print(f"bundle valid: {report['algorithm']} key={report['key_id']}")
        else:
            print("bundle invalid: " + ", ".join(report["reasons"]),
                  file=sys.stderr)
        return 0 if report["valid"] else 1
    except (OSError, ValueError, TypeError) as exc:
        print(f"lasr bundle: {exc}", file=sys.stderr)
        return 2

def _add_transparent_egress(sub: argparse._SubParsersAction) -> None:
    te = sub.add_parser(
        "transparent-egress",
        help="plan, verify, or apply reviewable nftables transparent egress rules")
    te.add_argument("--ip", action="append", default=[],
                    help="pinned allow IP (repeatable; at least one required)")
    te.add_argument("--host", action="append", default=[],
                    help="documented allow host for audit only (repeatable)")
    te.add_argument("--proxy-port", type=int, default=8899,
                    help="loopback egress proxy port for redirects")
    te.add_argument("--uid", default="lasr",
                    help="proxy owner uid excluded from redirect (avoid recursion)")
    te.add_argument("--dns", action="append", default=[],
                    help="allowed DNS resolver IP (repeatable)")
    te.add_argument("--apply", action="store_true",
                    help="apply the ruleset (requires root and nft)")
    te.add_argument("--rollback", action="store_true",
                    help="delete the ruleset (requires root and nft)")
    te.add_argument("--verify", action="store_true",
                    help="read-only check whether the nftables table is installed")
    te.add_argument("--json", action="store_true", help="emit JSON")

def _cmd_transparent_egress(args: argparse.Namespace) -> int:
    from .transparent_egress import (apply_transparent_egress,
                                     plan_transparent_egress,
                                     verify_transparent_egress)
    try:
        if args.verify:
            result = verify_transparent_egress()
        else:
            plan = plan_transparent_egress(
                args.ip, args.proxy_port, uid=args.uid,
                dns_servers=args.dns, allow_hosts=args.host)
            result = apply_transparent_egress(
                plan, apply=args.apply, rollback=args.rollback)
            if not args.apply and not args.rollback:
                result = plan
    except (OSError, ValueError) as exc:
        print(f"lasr transparent-egress: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif "nftables" in result:
        print(result["nftables"], end="")
    else:
        print(json.dumps(result, sort_keys=True))
    return 0 if result.get("applied", True) else 1

def _add_egress_proxy(sub: argparse._SubParsersAction) -> None:
    ep = sub.add_parser(
        "egress-proxy",
        help="run a loopback egress allowlist proxy with pinned connections")
    ep.add_argument("--db", default="lasr.db", help="SQLite event database path")
    ep.add_argument("--run-id", default="egress-proxy", help="run id for audit events")
    ep.add_argument("--allow", action="append", default=[],
                    help="allowed host or *.suffix (repeatable; default deny all)")
    ep.add_argument("--port", type=int, default=0,
                    help="loopback listen port (0 = ephemeral)")
    ep.add_argument("--allow-private", action="store_true",
                    help="allow private/loopback targets (local lab only)")
    ep.add_argument("--print-url", action="store_true",
                    help="print the proxy URL as JSON and exit")

def _cmd_egress_proxy(args: argparse.Namespace) -> int:
    from .egress_proxy import EgressAllowlist, EgressProxy
    from .network_guard import NetworkGuard
    store = EventStore(args.db)
    proxy = EgressProxy(
        store=store, run_id=args.run_id,
        allowlist=EgressAllowlist(args.allow),
        guard=NetworkGuard(allow_private=args.allow_private)).start(port=args.port)
    try:
        if args.print_url:
            print(json.dumps({"proxy_url": proxy.proxy_url,
                              "allowlist": proxy.allowlist.to_dict()}))
            return 0
        print(f"egress-proxy: {proxy.proxy_url} "
              f"(allow={proxy.allowlist.to_dict()})", file=sys.stderr)
        try:
            if proxy._thread is not None:
                proxy._thread.join()
        except KeyboardInterrupt:
            return 0
        return 0
    finally:
        proxy.close()
        store.close()

def _add_host_attention(sub: argparse._SubParsersAction) -> None:
    ha = sub.add_parser(
        "host-attention",
        help="report per-host attention share and starvation status for a run")
    ha.add_argument("--db", default="lasr.db", help="SQLite event database path")
    ha.add_argument("--run-id", help="run id (default: latest run)")
    ha.add_argument("--max-share", type=float, default=0.75)
    ha.add_argument("--min-checks", type=int, default=2)
    ha.add_argument("--json", action="store_true", help="emit JSON")

def _cmd_host_attention(args: argparse.Namespace) -> None:
    from .attention import (AttentionPolicy, assess_host_starvation,
                            build_attention_ledger)
    from .store import EventStore, select_run_id
    store = EventStore(args.db)
    try:
        events = store.list_events(limit=1_000_000)
        selected = select_run_id(events, args.run_id)
        from .tools_base import HuntScope
        scope_events = [e for e in events if str(
            (getattr(e, "payload", None) or {}).get("run_id") or "") == selected]
        hosts: list[str] = []
        for event in scope_events:
            if event.event_type in {"hunt.started", "harness.run_created"}:
                raw = (event.payload or {}).get("scope") or []
                if isinstance(raw, (list, tuple)):
                    hosts = [str(item) for item in raw if str(item).strip()]
                    break
        if not hosts:
            print("lasr host-attention: no scope recorded for this run",
                  file=sys.stderr)
            raise SystemExit(2)
        scope = HuntScope.build(None, hosts)
        ledger = build_attention_ledger(events, scope, run_id=selected)
        policy = AttentionPolicy(max_share=args.max_share,
                                 min_checks_per_host=args.min_checks)
        report = {"run_id": selected, "ledger": ledger,
                  "starvation": assess_host_starvation(ledger, policy)}
    finally:
        store.close()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    print(f"host-attention: run={selected} effort={ledger['total_effort']}")
    for host, data in sorted(ledger["hosts"].items()):
        print(f"  {host:36} intents={data['intents']:>3} "
              f"checks={data['checks']:>3} share={data['share']:.2f}")
    star: dict[str, Any] = report["starvation"]  # type: ignore[assignment]
    print("dominant: " + (", ".join(star["dominant"]) or "(none)"))
    print("starving: " + (", ".join(star["starving"]) or "(none)"))

def _add_launch_groups(sub: argparse._SubParsersAction) -> None:
    lg = sub.add_parser(
        "launch-groups",
        help="split a concrete or wildcard scope into 3-5 host launch groups")
    lg.add_argument("--db", default="lasr.db", help="SQLite event database path")
    lg.add_argument("--run-id", help="read observed hosts from this run")
    lg.add_argument("--target", help="target URL or host")
    lg.add_argument("--scope", action="append", default=[],
                    help="in-scope host or *.suffix (repeatable)")
    lg.add_argument("--group-size", type=int, default=4,
                    help="group size 3-5 (default 4)")
    lg.add_argument("--json", action="store_true", help="emit JSON")

def _cmd_launch_groups(args: argparse.Namespace) -> None:
    from .host_groups import format_launch_groups, plan_launch_groups
    events = []
    if args.run_id:
        store = EventStore(args.db)
        try:
            events = store.list_events(limit=1_000_000)
        finally:
            store.close()
    try:
        plan = plan_launch_groups(
            args.target, args.scope or None, events=events,
            group_size=args.group_size)
    except (OSError, ValueError) as exc:
        print(f"lasr launch-groups: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if args.json:
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        print(format_launch_groups(plan, db=args.db))

def _add_coldgraph(sub: argparse._SubParsersAction) -> None:
    cg = sub.add_parser(
        "coldgraph",
        help="build a lossy event digest with expandable references")
    cg.add_argument("--db", default="lasr.db", help="SQLite event database path")
    cg.add_argument("--run-id", help="run id (default: latest run)")
    cg.add_argument("--expand", help="expand one digest reference to events")
    cg.add_argument("--json", action="store_true", help="emit JSON")
    cg.add_argument("--max-events", type=int, default=2000)

def _cmd_coldgraph(args: argparse.Namespace) -> None:
    from .coldgraph import build_coldgraph, expand_digest, format_coldgraph
    store = EventStore(args.db)
    try:
        report = build_coldgraph(store, args.run_id, max_events=args.max_events)
        result: Any = (expand_digest(store, report, args.expand)
                       if args.expand else report)
    except (OSError, ValueError) as exc:
        print(f"lasr coldgraph: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    finally:
        store.close()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.expand:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(format_coldgraph(report))

def _add_state_graph(sub: argparse._SubParsersAction) -> None:
    state = sub.add_parser(
        "state-graph",
        help="project a bounded state graph (runs, intents, calls, evidence, "
             "findings, identities, canaries, OOB) from the event ledger")
    state.add_argument("--db", default="lasr.db", help="SQLite event database path")
    state.add_argument("--run-id", help="run id (default: latest hunt run in the database)")
    state.add_argument("--json", action="store_true",
                       help="emit the full bounded graph as JSON")
    state.add_argument("--max-nodes", type=int, default=2000,
                       help="maximum nodes in the projection")
    state.add_argument("--max-edges", type=int, default=4000,
                       help="maximum edges in the projection")
    state.add_argument("--max-rows", type=int, default=40,
                       help="maximum nodes/edges to print in text mode")

def _cmd_state_graph(args: argparse.Namespace) -> None:
    from .state_graph import build_state_graph

    store = EventStore(args.db)
    try:
        graph = build_state_graph(store, run_id=args.run_id,
                                  max_nodes=args.max_nodes,
                                  max_edges=args.max_edges)
    finally:
        store.close()
    data = graph.to_dict()
    if args.json:
        print(json.dumps(data, indent=2))
        return
    print(f"Run: {graph.run_id or '(none)'}")
    print(f"Nodes: {len(graph.nodes)}  Edges: {len(graph.edges)}  "
          f"Truncated: {str(graph.truncated).lower()}")
    if data["counts"]:
        print("Node types: " + ", ".join(
            f"{kind}={count}" for kind, count in data["counts"].items()))
    limit = max(1, args.max_rows)
    for node in data["nodes"][:limit]:
        print(f"  node {node['id']} [{node['type']}] {node['label']}")
    for edge in data["edges"][:limit]:
        print(f"  edge {edge['source']} -[{edge['relation']}]-> {edge['target']}")

def _add_chains(sub: argparse._SubParsersAction) -> None:
    chains = sub.add_parser(
        "chains",
        help="inspect the derived attack-chain graph for a run")
    chains.add_argument("--db", default="lasr.db", help="SQLite event database path")
    chains.add_argument("--run-id", help="run id (default: latest hunt run)")
    chains.add_argument("--limit", type=int, default=10,
                        help="maximum chains to print in text mode")
    chains.add_argument("--json", action="store_true",
                        help="emit the full chain graph as JSON")

def _cmd_chains(args: argparse.Namespace) -> None:
    from .playbooks import derive_attack_chains

    store = EventStore(args.db)
    try:
        run_id = args.run_id
        if not run_id:
            events = store.events_by_type(["hunt.started", "hunt.summary"])
            for event in reversed(events):
                candidate = str((event.payload or {}).get("run_id") or "")
                if candidate:
                    run_id = candidate
                    break
        graph = derive_attack_chains(store, run_id or "")
    finally:
        store.close()
    data = graph
    if args.json:
        print(json.dumps(data, indent=2))
        return
    summary = data.get("summary") or {}
    print(f"Run: {run_id or '(none)'}")
    print(f"Nodes: {summary.get('nodes', 0)}  Edges: {summary.get('edges', 0)}  "
          f"Chains: {data.get('count', 0)}")
    nodes = {str(node.get("id") or ""): node
             for node in data.get("nodes") or []}
    for chain in (data.get("chains") or [])[:max(1, int(args.limit))]:
        labels = []
        for node_id in chain.get("nodes") or []:
            node = nodes.get(node_id) or {}
            labels.append(f"{node.get('kind', '?')}:{node.get('label', node_id)}")
        print(f"  [{len(chain.get('nodes') or [])}] "
              f"{' > '.join(labels)} "
              f"classes={','.join(chain.get('classes') or [])}")

def _add_delivery(sub: argparse._SubParsersAction) -> None:
    delivery = sub.add_parser(
        "delivery",
        help="build the typed delivery contract, proof summary, and matrix for a run")
    delivery.add_argument("--db", default="lasr.db", help="SQLite event database path")
    delivery.add_argument("--run-id", help="run id (default: latest hunt run)")
    delivery.add_argument("--json", action="store_true",
                          help="emit delivery, completeness, and repair info as JSON")
    delivery.add_argument("--markdown", action="store_true",
                          help="emit the human-readable Markdown report")
    draft_group = delivery.add_mutually_exclusive_group()
    draft_group.add_argument(
        "--draft", action="store_true",
        help="emit an UNREDACTED draft built only from verified findings")
    draft_group.add_argument(
        "--finalize", action="store_true",
        help="apply finalization redaction to the report (default for export)")
    delivery.add_argument("--out", help="write the delivery JSON to this path (mode 600)")
    delivery.add_argument("--repair", action="store_true",
                          help="run one bounded LLM repair turn if the completeness gate fails")
    delivery.add_argument("--provider", help="saved provider profile for repair")
    delivery.add_argument("--model", help="model for repair")
    delivery.add_argument("--base-url", help="OpenAI-compatible base URL for repair")
    delivery.add_argument("--llm-timeout", type=float)
    delivery.add_argument(
        "--sarif", metavar="PATH", default=None,
        help="also write SARIF 2.1.0 findings to PATH (or - for stdout); "
             "uses the finalized (redacted) delivery, never --draft")

def _cmd_delivery(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        events = store.list_events(limit=1_000_000)
        delivery = build_delivery(store, args.run_id, events=events)
        gate = CompletenessGate(store)
        result = gate.check(delivery)
        repair_info: dict = {"attempted": False}
        if not result.passed and args.repair:
            try:
                spec = resolve_provider_for_role("worker", args)
                provider = _provider_from_spec(spec, args.llm_timeout)
            except ValueError as exc:
                print(f"lasr delivery: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            delivery, repair_info = repair_delivery(
                provider, delivery, result.errors, gate=gate)
            result = gate.check(delivery)
            if repair_info.get("attempted"):
                store.append("hunt.delivery_repair", {
                    "run_id": delivery.get("run_id", ""), **repair_info})
        # Drafts stay unredacted for local review and contain verified
        # findings only; finalization is the explicit redaction boundary.
        draft_mode = bool(getattr(args, "draft", False))
        explicit_finalize = bool(getattr(args, "finalize", False)) and not draft_mode
        raw_delivery = delivery
        if draft_mode:
            delivery = build_report_draft(delivery)
        else:
            delivery = finalize_report_draft(delivery).content
        if args.out:
            path = Path(args.out)
            if explicit_finalize:
                path.parent.mkdir(parents=True, exist_ok=True)
                export_finalized_report(path, raw_delivery)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(prefix=".delivery-", dir=str(path.parent))
                try:
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump(delivery, handle, indent=2)
                        handle.write("\n")
                    os.replace(tmp_name, path)
                    os.chmod(path, 0o600)
                except Exception:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
        sarif_path = getattr(args, "sarif", None)
        if sarif_path is not None:
            if draft_mode:
                print("lasr delivery: --sarif cannot be combined with --draft "
                      "(draft is unredacted)", file=sys.stderr)
                raise SystemExit(2)
            from .sarif_export import build_sarif, write_sarif
            if sarif_path == "-":
                sarif_document = build_sarif(delivery)
            else:
                write_sarif(delivery, sarif_path)
        render_fn = render_report_draft if draft_mode else render_markdown
        if args.json:
            print(json.dumps({"delivery": delivery,
                              "draft": draft_mode,
                              "completeness": result.to_dict(),
                              "repair": repair_info}, indent=2))
        elif args.markdown:
            print(terminal_safe(render_fn(delivery)))
        else:
            print(terminal_safe(render_fn(delivery)))
            print(f"Completeness gate: {'PASS' if result.passed else 'FAIL'} "
                  f"({result.score:.2f})")
            for error in result.errors:
                print(f"  - {error}")
        if sarif_path == "-":
            print(json.dumps(sarif_document, indent=2, sort_keys=True))
        elif sarif_path is not None:
            print(f"SARIF written: {sarif_path}", file=sys.stderr)
    finally:
        store.close()


def _add_report(sub: argparse._SubParsersAction) -> None:
    report = sub.add_parser(
        "report",
        help="show a crisp report summary, markdown, JSON, or SARIF for a hunt run")
    report.add_argument("--db", default="lasr.db", help="SQLite event database path")
    report.add_argument("--run-id", help="run id (default: latest hunt run)")
    report.add_argument(
        "--format", choices=["summary", "markdown", "json", "sarif"],
        default="summary",
        help="output format (default: summary)")
    report.add_argument("--out", help="write output to PATH (mode 0600)")


def _cmd_report(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        events = store.list_events(limit=1_000_000)
        delivery = build_delivery(store, args.run_id, events=events)
        completeness = CompletenessGate(store).check(delivery)
        delivery = finalize_report_draft(delivery).content
    finally:
        store.close()

    fmt = args.format
    if fmt == "summary":
        stdout_text = format_report_summary(delivery, completeness)
        file_text = format_report_summary(delivery, completeness, color=False) + "\n"
        if args.out:
            write_private_text(args.out, file_text)
        print(stdout_text)
    elif fmt == "markdown":
        rendered = terminal_safe(render_markdown(delivery))
        file_text = rendered if rendered.endswith("\n") else rendered + "\n"
        if args.out:
            write_private_text(args.out, file_text)
        print(rendered.rstrip("\n"))
    elif fmt == "json":
        rendered = json.dumps(delivery, indent=2)
        if args.out:
            write_private_text(args.out, rendered + "\n")
        print(rendered)
    elif fmt == "sarif":
        from .sarif_export import build_sarif, write_sarif
        sarif_doc = build_sarif(delivery)
        if args.out:
            write_sarif(delivery, args.out)
        print(json.dumps(sarif_doc, indent=2, sort_keys=True))


def _add_completion(sub: argparse._SubParsersAction) -> None:
    completion = sub.add_parser(
        "completion",
        help="generate shell completion scripts for bash, zsh, or fish",
        description="Generate shell completion scripts dynamically from LASR's "
                    "registered subcommands and options.",
        epilog=(
            "Examples:\n"
            "  eval \"$(lasr completion bash)\"\n"
            "  eval \"$(lasr completion zsh)\"\n"
            "  lasr completion fish | source"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    completion.add_argument(
        "shell", choices=list(SUPPORTED_SHELLS),
        help="target shell (bash, zsh, or fish)")

def _add_usage(sub: argparse._SubParsersAction) -> None:
    usage = sub.add_parser(
        "usage", help="show the USD usage ledger and budget summary")
    usage.add_argument("--db", default="lasr.db", help="SQLite event database path")
    usage.add_argument("--run-id", help="objective/run id (default: all runs)")
    usage.add_argument("--json", action="store_true", help="emit JSON")

def _cmd_usage(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        ledger = BudgetLedger(store)
        summary = ledger.summary(objective_id=args.run_id)
        if args.json:
            print(json.dumps(summary, indent=2))
            return
        print(f"calls: {summary['calls']}")
        print(f"input_tokens: {summary['input_tokens']}")
        print(f"output_tokens: {summary['output_tokens']}")
        print(f"cached_input_tokens: {summary['cached_input_tokens']}")
        _pct = summary.get("cached_input_pct")
        print(f"cached_input_pct: {_pct if _pct is not None else 'n/a'}")
        print(f"cost_usd: {summary['cost_usd']:.6f}")
        if "confirmed_findings" in summary:
            per_finding = summary.get("cost_per_confirmed_finding_usd")
            per_text = (f"{per_finding:.6f}" if per_finding is not None
                        else "n/a")
            print(f"confirmed_findings: {summary['confirmed_findings']}  "
                  f"held_findings: {summary.get('held_findings', 0)}  "
                  f"cost_per_confirmed_finding_usd: {per_text}")
        accounting = summary.get("token_accounting") or {}
        if accounting:
            print(f"token_accounting: {accounting.get('status', 'unknown')} "
                  f"(tokenizer={accounting.get('default_tokenizer', 'char/4-approx')}, "
                  f"estimated_calls={accounting.get('estimated_calls', 0)}, "
                  f"provider_reported_calls={accounting.get('provider_reported_calls', 0)}, "
                  f"input_estimate_abs_delta={accounting.get('input_estimate_abs_delta', 0)})")
    finally:
        store.close()

def _add_cleanup(sub: argparse._SubParsersAction) -> None:
    cleanup = sub.add_parser(
        "cleanup",
        help="clean workspace spill files and optionally compact passive EventStore noise")
    cleanup.add_argument(
        "workspace", nargs="?", default=None,
        help="workspace directory to clean (optional when --compact-db is set)")
    cleanup.add_argument("--max-spill-files", type=int, default=200)
    cleanup.add_argument("--max-spill-bytes", type=int)
    cleanup.add_argument("--stale-tmp-seconds", type=float, default=300.0)
    cleanup.add_argument(
        "--compact-db", default=None,
        help="EventStore SQLite DB to compact (deduplicate passive canary events & slim inline browser.network)")
    cleanup.add_argument(
        "--dry-run", action="store_true",
        help="preview --compact-db savings without modifying the DB")
    cleanup.add_argument("--json", action="store_true", help="emit JSON")

def _cmd_cleanup(args: argparse.Namespace) -> None:
    payload: dict[str, Any] = {}
    if args.workspace:
        budget = DiskBudget(
            args.workspace, max_spill_files=args.max_spill_files,
            max_spill_bytes=args.max_spill_bytes,
            stale_tmp_seconds=args.stale_tmp_seconds)
        removed = budget.cleanup()
        status = budget.status().to_dict()
        payload["removed"] = removed
        payload["status"] = status
    if args.compact_db:
        from .store import compact_store_noise
        payload["compact_db"] = compact_store_noise(
            args.compact_db, dry_run=bool(args.dry_run))
    if not payload:
        raise SystemExit("cleanup requires a workspace path or --compact-db <db>")
    if args.json:
        print(json.dumps(payload, indent=2))
        return
    if "removed" in payload:
        removed = payload["removed"]
        status = payload["status"]
        print(f"removed_files: {removed['files']}")
        print(f"removed_bytes: {removed['bytes']}")
        print(f"workspace_bytes: {status['workspace_bytes']}")
        print(f"spill_files: {status['spill_files']}")
    if "compact_db" in payload:
        c = payload["compact_db"]
        print(
            f"compact_db: {c['db_path']} "
            f"events={c['events_before']}->{c['events_after']} "
            f"(canary_dropped={c['canary_dropped']}, "
            f"browser_network_slimmed={c['browser_network_slimmed']})"
        )
        if not c.get("dry_run"):
            print(
                f"bytes: {c['before_bytes']}->{c['after_bytes']} "
                f"(saved={c['saved_bytes']}, chain_verified={c.get('chain_verified')})"
            )

def _add_skills(sub: argparse._SubParsersAction) -> None:
    skills = sub.add_parser(
        "skills", help="list or show skill playbooks and specialist roles")
    ssub = skills.add_subparsers(dest="skills_command", required=True)
    lst = ssub.add_parser("list", help="list available skills and specialists")
    lst.add_argument("--skills-dir",
                     help="custom skills directory (default LASR_SKILLS_DIR or ~/.config/lasr/skills)")
    lst.add_argument("--json", action="store_true")
    show = ssub.add_parser("show", help="show one skill playbook or specialist")
    show.add_argument("name")
    show.add_argument("--skills-dir",
                      help="custom skills directory (default LASR_SKILLS_DIR or ~/.config/lasr/skills)")
    show.add_argument("--json", action="store_true")
    sync = ssub.add_parser(
        "sync",
        help="install/refresh the bundled host-agent prompts (lasr-hunter skill "
             "and agent files) so agents see the current tool arsenal")
    sync.add_argument("--home", default=None,
                      help="target home directory (default: current user's home)")
    sync.add_argument("--existing-only", action="store_true",
                      help="only refresh prompts that are already installed")
    sync.add_argument("--dry-run", action="store_true",
                      help="report what would change without writing files")
    sync.add_argument("--json", action="store_true")

def _cmd_skills(args: argparse.Namespace) -> None:
    if getattr(args, "skills_command", "") == "sync":
        from .host_agents import sync_host_prompts
        res = sync_host_prompts(
            getattr(args, "home", None),
            existing_only=bool(getattr(args, "existing_only", False)),
            dry_run=bool(getattr(args, "dry_run", False)))
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2, sort_keys=True))
            return
        for item in res["results"]:
            print(f"{item['action']:16} {item['target']}")
        print(f"changed={res['changed']} dry_run={res['dry_run']}")
        return
    try:
        skills = SkillLibrary.load(args.skills_dir)
        specialists = SpecialistRegistry.load(args.skills_dir)
    except SkillError as exc:
        print(f"lasr skills: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if args.skills_command == "list":
        if args.json:
            print(json.dumps({"skills": skills.catalog(),
                              "specialists": specialists.catalog(),
                              "errors": list(getattr(skills, "errors", []) or [])},
                             indent=2))
            return
        for _err in getattr(skills, "errors", []) or []:
            print(f"  [skill load error] {_err}", file=sys.stderr)
        print("Skills:")
        for name in skills.names():
            skill = skills.get(name)
            if skill is None:
                continue
            classes = ",".join(skill.classes) or "-"
            print(f"  {name}: {skill.title} [{skill.source}] classes={classes}")
        print("Specialists:")
        for name in specialists.names():
            specialist = specialists.get(name)
            if specialist is None:
                continue
            linked = ",".join(specialist.skills) or "-"
            print(f"  {name}: {specialist.title} [{specialist.source}] skills={linked}")
        return
    skill = skills.get(args.name)
    if skill is not None:
        if args.json:
            print(json.dumps(skill.to_dict(), indent=2))
        else:
            print(skill.render())
        return
    specialist = specialists.get(args.name)
    if specialist is not None:
        if args.json:
            print(json.dumps(specialist.to_dict(), indent=2))
        else:
            print(specialist.render())
        return
    print(f"lasr skills: unknown skill or specialist {args.name!r}", file=sys.stderr)
    raise SystemExit(2)

def _add_packs(sub: argparse._SubParsersAction) -> None:
    packs = sub.add_parser(
        "packs", help="search, read, and verify bundled offline skill/knowledge packs")
    psub = packs.add_subparsers(dest="packs_command", required=True)
    lst = psub.add_parser("list", help="list bundled packs with coverage labels")
    lst.add_argument("--json", action="store_true")
    show = psub.add_parser("show", help="show one bundled pack manifest entry")
    show.add_argument("pack")
    show.add_argument("--json", action="store_true")
    search = psub.add_parser("search", help="search bundled packs offline")
    search.add_argument("query")
    search.add_argument("--pack", default="", help="pack id filter")
    search.add_argument("--domain", default="", help="domain filter")
    search.add_argument("--kind", default="",
                        help="item kind filter (skill, playbook, expert, "
                             "knowledge, payload, taxonomy, rules, reference)")
    search.add_argument("--stage", choices=["", "starter", "guided", "advanced"],
                        default="", help="readiness stage filter")
    search.add_argument("--limit", type=int, default=5, help="max matches (1-50)")
    search.add_argument("--json", action="store_true")
    read = psub.add_parser("read", help="read one bundled pack item")
    read.add_argument("item_id")
    read.add_argument("--query", default="", help="select query-relevant chunks")
    read.add_argument("--offset", type=int, default=0, help="character offset")
    read.add_argument("--max-chars", type=int, default=4000, help="max content chars")
    read.add_argument("--json", action="store_true")
    resolve = psub.add_parser(
        "resolve", help="resolve one typed Pojun/Plumb/ARTEX or bounded graph entry")
    resolve.add_argument("reference")
    resolve.add_argument("--context", default="", help="context for curated Plumb playbook selection")
    resolve.add_argument("--taxonomy", default="", help="optional ARTEX taxonomy")
    resolve.add_argument("--expand", action="store_true", help="bounded graph expansion instead of single entry")
    resolve.add_argument("--max-depth", type=int, default=2, help="graph depth, up to 4")
    resolve.add_argument("--max-nodes", type=int, default=16, help="graph nodes, up to 64")
    resolve.add_argument("--max-edges", type=int, default=64, help="graph edges, up to 256")
    resolve.add_argument("--json", action="store_true")
    verify = psub.add_parser("verify", help="verify pack manifest checksums")
    verify.add_argument("--json", action="store_true")

def _print_pack_resolution(result: dict[str, Any]) -> None:
    """Render a bounded human summary; --json keeps full structured data."""
    if "root" in result:
        print(f"root: {result['root']}")
        print(f"nodes: {len(result.get('nodes') or [])}; edges: {len(result.get('edges') or [])}")
        for issue in result.get("missing_dependencies") or []:
            print(f"  missing: {json.dumps(issue, ensure_ascii=False)}")
        for issue in result.get("cycles") or []:
            print(f"  cycle: {json.dumps(issue, ensure_ascii=False)}")
        return
    print(result.get("id") or result.get("root") or "resolved")
    if result.get("title"):
        print(f"title: {result['title']}")
    entry = result.get("entry")
    if isinstance(entry, dict):
        print(f"description: {entry.get('description', '')}")
        for check in entry.get("checks") or []:
            print(f"  check: {check}")
    roster = result.get("roster")
    if isinstance(roster, dict):
        print(f"title: {roster.get('title', '')}")
        print(f"agent: {result.get('agents', {}).get('item_id')}")
        print(f"checks: {result.get('checks', {}).get('item_id')}")
    record = result.get("record")
    if isinstance(record, dict):
        print(f"description: {record.get('check', '')}")


def _cmd_resolve_pack(args: argparse.Namespace) -> None:
    from .pack_graph import PackGraph, PackGraphError

    reference = str(args.reference or "").strip()
    try:
        graph = PackGraph.load()
        if args.expand:
            result = graph.expand(
                reference, max_depth=args.max_depth,
                max_nodes=args.max_nodes, max_edges=args.max_edges,
                include_content=False,
            )
        elif reference.startswith(("pojun.", "knowledge.")):
            result = graph.read_domain_entry(reference)
        elif reference.startswith(("plumb.expert.", "expert.")):
            result = graph.resolve_expert(reference, context=args.context or "")
        else:
            result = graph.resolve_taxonomy(reference, taxonomy=args.taxonomy or "")
    except PackGraphError as exc:
        print(f"lasr packs resolve: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    # Default output is a compact human summary; --json emits complete records.
    _print_pack_resolution(result)


def _cmd_packs(args: argparse.Namespace) -> None:
    from .packs import PackError, PackLibrary

    try:
        library = PackLibrary.load()
    except PackError as exc:
        print(f"lasr packs: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    try:
        if args.packs_command == "resolve":
            return _cmd_resolve_pack(args)
        if args.packs_command == "list":
            packs = library.packs()
            if args.json:
                print(json.dumps({"packs": packs}, indent=2))
                return
            print("Bundled offline packs:")
            for pack in packs:
                coverage = pack["coverage"]
                print(
                    f"  {pack['id']}: {pack['title']} ({pack['item_count']} items; "
                    f"c2={'yes' if coverage.get('c2') else 'no'}, "
                    f"soc={'yes' if coverage.get('soc') else 'no'}, "
                    f"dfir={'yes' if coverage.get('dfir') else 'no'}; "
                    f"license={pack['license']})")
            return
        if args.packs_command == "show":
            pack = library.get_pack(args.pack)
            if args.json:
                print(json.dumps(pack, indent=2))
                return
            coverage = pack["coverage"]
            print(f"Pack: {pack['id']} - {pack['title']}")
            print(f"Items: {pack['item_count']}  License: {pack['license']}")
            print("Coverage: " + ", ".join(
                f"{key}={'yes' if value else 'no'}"
                for key, value in coverage.items()))
            print(f"Coverage note: {pack['coverage_note']}")
            print(f"Source: {pack['source_repo']} @ {pack['source_commit']}")
            print(f"Attribution: {pack['attribution']}")
            print("License files: " + ", ".join(pack["license_files"] or ["-"]))
            print("Notice files: " + ", ".join(pack["notice_files"] or ["-"]))
            return
        if args.packs_command == "search":
            results = library.search(
                args.query, pack=args.pack, domain=args.domain,
                kind=args.kind, stage=args.stage, limit=args.limit)
            if args.json:
                print(json.dumps({
                    "query": args.query, "pack": args.pack,
                    "domain": args.domain, "limit": args.limit,
                    "count": len(results), "results": results}, indent=2))
                return
            if not results:
                print("No pack matches.")
                return
            for hit in results:
                print(f"{hit['score']:>6} {hit['pack']} {hit['id']} - {hit['title']}")
                if hit.get("snippet"):
                    print(f"       {hit['snippet'][:200]}")
            return
        if args.packs_command == "read":
            result = library.read(
                args.item_id, query=args.query, offset=args.offset,
                max_chars=args.max_chars)
            if args.json:
                print(json.dumps(result, indent=2))
                return
            print(f"Item: {result['item_id']} ({result['kind']})")
            print(f"Pack: {result['pack']}  License: {result['license']}")
            print(f"Source: {result['source_url']} @ {result['source_commit']}")
            print(f"Attribution: {result['attribution']}")
            print("-----")
            print(result["content"])
            if result.get("truncated"):
                print(f"\n[truncated; total_chars={result['total_chars']} "
                      f"offset={result['offset']}]")
            return
        if args.packs_command == "verify":
            report = library.verify()
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(f"ok: {report['packs']} packs, {report['items']} items, "
                      f"{report['bytes']} bytes verified")
            return
    except PackError as exc:
        print(f"lasr packs: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

def _add_trace_search(sub: argparse._SubParsersAction) -> None:
    trace = sub.add_parser(
        "trace-search", help="search a hunt run's event trace")
    trace.add_argument("--db", default="lasr.db", help="SQLite event database path")
    trace.add_argument("--run-id", help="run id (default: latest hunt run in the database)")
    trace.add_argument("--query", default="", help="keywords to search for")
    trace.add_argument("--tool", help="filter by tool name")
    trace.add_argument("--intent-id", help="filter by intent id")
    trace.add_argument("--kind", help="filter by kind (tool_call, tool_result, finding, fact, ...)")
    trace.add_argument("--limit", type=int, default=10, help="maximum matches (1-100)")
    trace.add_argument("--max-snippet", type=int, default=400,
                       help="maximum snippet characters (80-2000)")
    trace.add_argument("--json", action="store_true")

def _cmd_trace_search(args: argparse.Namespace) -> None:
    store = EventStore(args.db)
    try:
        events = store.list_events(limit=1_000_000)
        run_id = args.run_id
        if not run_id:
            for event in reversed(events):
                if event.event_type == "hunt.started" and event.payload.get("run_id"):
                    run_id = event.payload["run_id"]
                    break
            if not run_id:
                for event in reversed(events):
                    if event.payload.get("run_id"):
                        run_id = event.payload["run_id"]
                        break
        result = search_trace(
            store, query=args.query, run_id=run_id or "",
            tool=args.tool or "", intent_id=args.intent_id or "",
            kind=args.kind or "", limit=args.limit,
            max_snippet=args.max_snippet, events=events)
    finally:
        store.close()
    if args.json:
        print(json.dumps({"run_id": run_id or "", **result}, indent=2))
        return
    if not result["matches"]:
        print("No trace matches.")
        return
    for match in result["matches"]:
        print(f"{match['seq']:>5} {match['kind']:<11} "
              f"{match['tool']:<14} {terminal_safe(match['snippet'])}")
    if result["truncated"]:
        print(f"... {result['total']} total matches; showing {result['count']}")

def _add_dashboard(sub: argparse._SubParsersAction) -> None:
    dash = sub.add_parser(
        "dashboard",
        help="serve the live loopback ledger dashboard (SSE, approvals, steering)")
    dash.add_argument("--db", default="lasr.db", help="SQLite event database path")
    dash.add_argument("--host", default="127.0.0.1",
                      help="loopback bind host (127.0.0.1, localhost, or ::1)")
    dash.add_argument("--port", type=int, default=8787, help="TCP port (0 picks a free port)")
    dash.add_argument("--control-dir",
                      help="operator control queue directory (default <db>.control)")
    dash.add_argument("--run-id", help="run id (default: latest hunt run in the database)")
    dash.add_argument("--poll-interval", type=float, default=0.5,
                      help="SSE ledger poll interval seconds")
    dash.add_argument("--auth-token", default=None,
                      help="require Bearer / X-LASR-Token on API calls (or set LASR_DASHBOARD_TOKEN)")

def _cmd_dashboard(args: argparse.Namespace) -> None:
    try:
        serve_dashboard(args.db, host=args.host, port=args.port,
                        control_dir=args.control_dir, run_id=args.run_id,
                        poll_interval=args.poll_interval,
                        auth_token=args.auth_token)
    except (ValueError, OSError) as exc:
        print(f"lasr dashboard: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

def _add_steer(sub: argparse._SubParsersAction) -> None:
    steer = sub.add_parser(
        "steer", help="queue operator steering or answer approvals for a hunt")
    ssub = steer.add_subparsers(dest="steer_command", required=True)
    def common(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--db", default="lasr.db", help="SQLite event database path")
        parser.add_argument("--control-dir",
                            help="operator control queue directory (default <db>.control)")
        parser.add_argument("--by", default="operator")
        parser.add_argument("--run-id", default="",
                            help="target one running hunt instead of leaving the command unassigned")
    message = ssub.add_parser("message", help="queue a message for the planner")
    message.add_argument("text")
    common(message)
    message.add_argument("--json", action="store_true")
    for name in ("pause", "resume", "stop"):
        cmd = ssub.add_parser(name, help=f"queue a {name} command")
        common(cmd)
        cmd.add_argument("--json", action="store_true")
    approve = ssub.add_parser("approve", help="approve a pending tool request")
    approve.add_argument("request_id")
    approve.add_argument("--reason", default="operator approved")
    common(approve)
    approve.add_argument("--json", action="store_true")
    deny = ssub.add_parser("deny", help="deny a pending tool request")
    deny.add_argument("request_id")
    deny.add_argument("--reason", default="operator denied")
    common(deny)
    deny.add_argument("--json", action="store_true")
    pending = ssub.add_parser("pending", help="show pending approvals and queued commands")
    pending.add_argument("--db", default="lasr.db", help="SQLite event database path")
    pending.add_argument("--control-dir",
                         help="operator control queue directory (default <db>.control)")
    pending.add_argument("--run-id", default="",
                         help="only show steering commands for one hunt")
    pending.add_argument("--json", action="store_true")

def _cmd_steer(args: argparse.Namespace) -> None:
    control = ControlPlane(args.db, args.control_dir)
    command = args.steer_command
    if command == "pending":
        payload = {"approvals": control.approvals.pending(),
                   "steering": control.steering.pending(
                       run_id=getattr(args, "run_id", "") or None)}
        if args.json:
            print(json.dumps(payload, indent=2))
            return
        if not payload["approvals"] and not payload["steering"]:
            print("No pending approvals or steering commands.")
            return
        for item in payload["approvals"]:
            print(f"approval {item.get('request_id', '')}  {item.get('tool', '')}  "
                  f"{item.get('risk_level', '')}  {item.get('intent_id', '')}")
        for item in payload["steering"]:
            print(f"steer    {item.get('command', '')}  {item.get('text', '')}")
        return
    if command in {"approve", "deny"}:
        try:
            decision = control.approvals.decide(
                args.request_id, command == "approve",
                reason=args.reason, by=args.by)
        except (KeyError, ValueError) as exc:
            print(f"lasr steer: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        if args.json:
            print(json.dumps(decision, indent=2))
        else:
            print(f"{'approved' if decision['approved'] else 'denied'} "
                  f"{decision['request_id']}")
        return
    text = getattr(args, "text", "")
    try:
        record = control.steering.submit(
            command, text, by=args.by,
            run_id=getattr(args, "run_id", "") or None)
    except ValueError as exc:
        print(f"lasr steer: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print(f"queued {record['command']} {record['id']}")

def _cmd_scope(args: argparse.Namespace) -> None:
    from .gate import HostRegistry

    store = EventStore(args.db)
    try:
        registry = HostRegistry(store)
        if args.scope_command == "list":
            snapshot = registry.snapshot()
            if args.json:
                print(json.dumps(snapshot, indent=2))
                return
            if not snapshot["approved"] and not snapshot["discovered"]:
                print("No discovered or approved hosts in this database.")
                return
            for host in snapshot["approved"]:
                reason = snapshot["approvals"].get(host, {}).get("reason", "")
                print(f"approved  {host}  ({reason})")
            for host in snapshot["pending"]:
                print(f"pending   {host}")
            return
        try:
            payload = registry.approve(args.host, args.reason, approved_by=args.by)
        except ValueError as exc:
            print(f"lasr scope: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(f"Approved host: {payload['host']} ({payload['reason']})")
    finally:
        store.close()


def _prepare_hunt_config(
    args: argparse.Namespace,
    *,
    allow_missing_goal: bool = False,
    dry_run: bool = False,
) -> tuple[HuntConfig, dict[str, str], tuple[str, ...], bool]:
    """Resolve resume state, vault defaults, and HuntConfig for live hunt or --explain."""
    if args.resume:
        from .sessions import load_run_state
        if dry_run and not Path(args.db).exists():
            raise ValueError(
                f"cannot resume {args.resume!r}: database {args.db} does not exist"
            )
        resume_store = EventStore(args.db)
        try:
            state = load_run_state(resume_store, args.resume)
        finally:
            resume_store.close()
        args.goal = args.goal or state["goal"]
        args.target = args.target or state["target"]
        if not args.scope:
            args.scope = list(state["scope"])
        if not args.workspace:
            args.workspace = state["workspace"]
        if args.mode is None:
            args.mode = state["mode"]
        if args.identify == "X-Bug-Bounty: Ini-Amin" and state.get("identify"):
            args.identify = state["identify"]
    if args.mode is None:
        args.mode = "team"
    extra_headers, secret_header_names = apply_program_defaults_to_hunt_args(args)
    cred_names = [
        item.strip()
        for item in str(getattr(args, "creds", "") or "").split(",")
        if item.strip()
    ]
    goal_set = bool(args.goal and str(args.goal).strip())
    if args.goal is not None and not str(args.goal).strip():
        raise ValueError("--goal is required unless --resume is given")
    if not goal_set and not allow_missing_goal:
        raise ValueError("--goal is required unless --resume is given")
    effective_goal = args.goal if goal_set else "(explain)"
    reviewer_enabled = resolve_reviewer_enabled(args)
    config = HuntConfig(
        goal=effective_goal, target=args.target, scope=args.scope,
        identify=args.identify, max_steps=args.max_steps,
        extra_headers=extra_headers,
        secret_header_names=secret_header_names,
        vault_path=getattr(args, "vault_path", None),
        program_slug=str(getattr(args, "program", "") or ""),
        credential_names=cred_names,
        mailbox_name=str(getattr(args, "mailbox", "") or ""),
        auto_recon=bool(getattr(args, "auto_recon", False)),
        max_llm_calls=args.max_llm_calls, max_tool_calls=args.max_tool_calls,
        timeout_seconds=args.timeout, workspace=args.workspace,
        mode=args.mode, workers=args.workers, max_rounds=args.max_rounds,
        max_tool_calls_per_intent=args.max_tool_calls_per_intent,
        max_llm_calls_per_intent=args.max_llm_calls_per_intent,
        max_tokens_per_intent=args.max_tokens_per_intent,
        max_cost_usd_per_intent=args.max_cost_usd_per_intent,
        max_seconds_per_intent=args.max_seconds_per_intent,
        max_tokens=args.max_tokens,
        provider_budgets=(
            json.loads(args.provider_budgets)
            if args.provider_budgets else {}),
        max_browser_tabs=args.max_browser_tabs,
        status_path=args.status_file,
        codemode=None if args.codemode is None else args.codemode == "on",
        codemode_max_inner_calls=args.codemode_max_inner_calls,
        tool_rag=args.tool_rag,
        tool_rag_limit=args.tool_rag_limit,
        approval_mode=args.approval_mode,
        approval_timeout=args.approval_timeout,
        approval_judge=args.approval_judge,
        interactive_approval=bool(getattr(args, "interactive_approval", False)),
        host_attention=(True if args.host_attention is None
                        else args.host_attention),
        attention_max_share=args.attention_max_share,
        attention_min_checks_per_host=args.attention_min_checks,
        launch_group_size=args.launch_group_size,
        kill_switch_path=args.kill_switch,
        max_intents=args.max_intents,
        max_intents_per_round=args.max_intents_per_round,
        require_intent_reason=args.require_intent_reason,
        loop_guard_repeats=args.loop_guard_repeats,
        max_no_progress_rounds=args.max_no_progress_rounds,
        frontier_limit=args.frontier_limit,
        frontier_gate_conclude=args.frontier_gate_conclude,
        max_rabbit_hole_calls=args.max_rabbit_hole_calls,
        reviewer_enabled=reviewer_enabled,
        reviewer_max_calls=args.reviewer_max_calls,
        reviewer_batch_size=args.reviewer_batch_size,
        max_cost_usd=args.max_cost_usd,
        prices_file=args.prices_file,
        max_workspace_bytes=args.max_workspace_bytes,
        max_db_bytes=args.max_db_bytes,
        max_spill_files=args.max_spill_files,
        min_free_disk_bytes=args.min_free_disk_bytes,
        settlement_enabled=args.settlement,
        provider_max_concurrency=args.provider_max_concurrency,
        provider_max_rpm=args.provider_max_rpm,
        circuit_failure_threshold=args.circuit_failure_threshold,
        circuit_cooldown_seconds=args.circuit_cooldown,
        skills_dir=args.skills_dir,
        source_index_path=args.source_index,
        disable_source_index=args.no_source_index,
        code_repo_path=args.code_repo,
        codegraph_enabled=(False if args.no_codegraph else None),
        codegraph_limit=args.codegraph_limit,
        ttda_enabled=not args.no_ttda,
        ttda_policy_path=args.ttda_policy,
        ttda_target_id=args.ttda_target_id or "",
        tokenizer=args.tokenizer,
        disposable_writes=args.disposable_writes,
        identities_path=args.identities,
        policy_path=args.policy,
        roe_path=args.roe,
        policy_bundle_path=args.policy_bundle,
        program_name=args.program_name,
        scanner_allowed=args.scanner_allowed,
        automation_allowed=args.automation_allowed,
        max_rps=args.max_rps,
        burst=args.burst,
        max_concurrency=args.max_concurrency,
        min_delay_ms=args.min_delay_ms,
        max_retries=args.max_retries,
        backoff_base_seconds=args.backoff_base,
        backoff_max_seconds=args.backoff_max,
        block_threshold=args.block_threshold,
        pause_on_block=args.pause_on_block,
        pause_seconds=args.pause_seconds,
        dedupe_window_seconds=args.dedupe_window,
        program_guidelines=args.program_guidelines,
        program_notes=args.program_notes,
        oob_base=args.oob_base or "",
        control_dir=args.control_dir,
        never_list_path=args.never_list,
        sandbox_limits_path=args.sandbox_limits,
        sandbox_backend=args.sandbox_backend,
        sandbox_image=args.sandbox_image,
        opplan_path=args.opplan,
        record_proxy=args.record_proxy,
        proxy_port=args.proxy_port,
        proxy_pool=args.proxy_pool,
        proxy_file=args.proxy_file,
        resume_run_id=args.resume)
    return config, extra_headers, secret_header_names, goal_set


def _add_soak_parser(sub: argparse._SubParsersAction[Any]) -> None:
    p = sub.add_parser(
        "soak",
        help="run the bounded soak harness repeatedly for --minutes and "
             "record every run (bounded local soak, not a multi-hour cert)",
        description=("Repeat the scripts/soak_lasr.py core loop (events, "
                     "evidence, budgets, graph, snapshots, dashboard, "
                     "tool calls) until --minutes elapses or one run "
                     "fails its ok gate. Each run summary is emitted as "
                     "JSON; exit code is non-zero when any run fails."),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_argument_group("Soak Options")
    g.add_argument("--minutes", type=float, default=0.0,
                   help="repeat runs until this many minutes elapsed "
                        "(0 = single run)")
    g.add_argument("--iterations", type=int, default=200,
                   help="core loop iterations per run (default 200)")
    g.add_argument("--tool-calls", type=int, default=0,
                   help="loopback http_request tool calls per run")
    g.add_argument("--db", default="",
                   help="SQLite ledger path (default: temporary directory)")
    g.add_argument("--json", action="store_true", dest="as_json",
                   help="full JSON output (default)")


def _load_soak_module() -> Any:
    import importlib.util
    candidates = [
        Path(__file__).resolve().parents[2] / "scripts" / "soak_lasr.py",
        Path.cwd() / "scripts" / "soak_lasr.py",
    ]
    for path in candidates:
        if path.is_file():
            spec = importlib.util.spec_from_file_location("lasr_soak_script", path)
            if spec is not None and spec.loader is not None:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module
    raise RuntimeError(
        "scripts/soak_lasr.py not found (expected a source checkout); "
        "run it directly from a repository checkout")


def cmd_soak(args: argparse.Namespace) -> int:
    import time
    module = _load_soak_module()
    deadline = time.monotonic() + max(0.0, float(args.minutes)) * 60.0
    summaries: list[dict[str, Any]] = []
    while True:
        ns = module._parse_args([
            "--iterations", str(int(args.iterations)),
            "--tool-calls", str(int(args.tool_calls)),
            *(["--db", str(args.db)] if args.db else []),
        ])
        summary = module.run_soak(ns)
        summaries.append(summary)
        if not summary.get("ok"):
            break
        if time.monotonic() >= deadline:
            break
    ok = bool(summaries) and all(bool(x.get("ok")) for x in summaries)
    print(json.dumps({
        "soak_runs": len(summaries),
        "ok": ok,
        "minutes_requested": float(args.minutes),
        "runs": summaries,
    }, indent=2, sort_keys=True, default=str))
    return 0 if ok else 1


def build_parser() -> LasrArgumentParser:
    """Construct the full top-level LASR CLI argument parser."""
    parser = LasrArgumentParser(
        prog="lasr",
        description=identity_banner(color=False),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"LASR {__version__}")
    sub = parser.add_subparsers(dest="command", required=False, metavar="<command>")
    sub.add_parser("tui", help="interactive LASR home: every lane, grouped menu")
    doctor = sub.add_parser(
        "doctor",
        help="check environment, providers, packs integrity, and optional tools")
    doctor.add_argument("--json", action="store_true",
                        help="emit readiness diagnostics as JSON")

    demo = sub.add_parser("demo", help="run an offline architecture demonstration")
    demo.add_argument("--db", default="lasr-demo.db", help="SQLite database path")
    demo.add_argument("--token-budget", type=int, default=450)

    benchmark = sub.add_parser("benchmark", help="run the offline context retrieval benchmark")
    benchmark.add_argument("--token-budget", type=int, default=350)
    benchmark.add_argument("--record", metavar="PATH",
                           help="append the result to a local hash-chained benchmark record file")
    benchmark.add_argument("--label", choices=["synthetic", "offline", "external"],
                           default="synthetic",
                           help="record label; synthetic/offline are not official scores")
    benchmark.add_argument("--notes", default="", help="free-form note stored with the record")

    hunt_bench = sub.add_parser(
        "hunt-benchmark",
        help="run the local-lab hunt benchmark with deterministic baseline")
    hunt_bench.add_argument("--record", metavar="PATH",
                            help="append the result to a local hash-chained benchmark record file")
    hunt_bench.add_argument("--label", choices=["synthetic", "offline", "external"],
                            default="synthetic",
                            help="record label; synthetic/offline are not official scores")
    hunt_bench.add_argument("--notes", default="", help="free-form note stored with the record")
    hunt_bench.add_argument("--case", action="append", dest="cases",
                            help="limit to a benchmark case id (repeatable)")
    hunt_bench.add_argument("--outcome-store", metavar="PATH",
                            help="append payload outcomes as JSONL to this path")

    lab_eval = sub.add_parser(
        "lab-eval",
        help="run configured payload checks against a Juice Shop/DVWA/"
             "PortSwigger lab target")
    lab_eval.add_argument("--lab", required=True,
                          choices=["dvwa", "juice_shop",
                                   "portswigger_academy"],
                          help="lab configuration id")
    lab_eval.add_argument("--case", action="append", dest="cases",
                          help="limit to a lab case id (repeatable)")
    lab_eval.add_argument("--outcome-store", metavar="PATH",
                          help="append payload outcomes as JSONL to this path")
    lab_eval.add_argument("--timeout", type=float, default=10.0,
                          help="per-request timeout in seconds")

    waf_bench = sub.add_parser(
        "waf-bench",
        help="run the deterministic local WAF and pentest benchmark")
    waf_bench.add_argument("--json", action="store_true",
                           help="print the benchmark summary as JSON")

    waf_live = sub.add_parser(
        "waf-live",
        help="probe one live URL for WAF signals and browser handoff")
    waf_live.add_argument("--url", required=True,
                          help="absolute http(s) URL to probe")
    waf_live.add_argument("--timeout", type=float, default=30.0,
                          help="per-request timeout in seconds")
    waf_live.add_argument("--no-browser", action="store_true",
                          help="skip the optional Camoufox browser handoff")
    waf_live.add_argument("--json", action="store_true",
                          help="print the probe result as JSON")

    from .waf_evasion import add_waf_evasion_parser
    add_waf_evasion_parser(sub)

    mcp_client_parser = sub.add_parser(
        "mcp-client",
        help="list or call tools on an external MCP server configured via "
             "LASR_MCP_SERVERS")
    mcp_client_parser.add_argument("--server", required=True,
                                    help="configured MCP server name")
    mcp_client_parser.add_argument("--tool", default=None,
                                    help="tool to call (omit to list tools)")
    mcp_client_parser.add_argument("--args", default="{}",
                                    help="JSON object of tool arguments")
    mcp_client_parser.add_argument("--timeout", type=float, default=60.0)
    mcp_client_parser.add_argument("--servers-json", default=None,
                                    help="inline server config JSON "
                                         "(overrides LASR_MCP_SERVERS)")

    bundle = sub.add_parser(
        "bundle",
        help="sign and verify canonical policy/RoE bundles")
    bsub = bundle.add_subparsers(dest="bundle_command", required=True)
    bsign = bsub.add_parser("sign", help="sign a policy and/or RoE contract")
    bsign.add_argument("--policy", help="policy JSON file")
    bsign.add_argument("--roe", help="RoE JSON file")
    bsign.add_argument("--out", required=True, help="output bundle path (mode 600)")
    bsign.add_argument("--meta", help="optional metadata JSON object")
    bsign.add_argument("--ed25519-key",
                       help="Ed25519 private key PEM/raw/base64 or PEM path")
    bsign.add_argument("--hmac-key-env",
                       help="environment variable holding the HMAC secret")
    bsign.add_argument("--force", action="store_true",
                       help="overwrite an existing bundle file")
    bverify = bsub.add_parser("verify", help="verify bundle signature and integrity")
    bverify.add_argument("path", help="bundle JSON path")
    bverify.add_argument("--ed25519-pubkey",
                         help="pinned Ed25519 public key PEM/raw/base64 or PEM path")
    bverify.add_argument("--hmac-key-env",
                         help="environment variable holding the HMAC secret")
    bverify.add_argument("--json", action="store_true",
                         help="emit the verification report as JSON")

    honeyguard = sub.add_parser(
        "honeyguard",
        help="scan an untrusted repository for trap artifacts (pickle models, "
             "git hooks, startup hooks) without executing anything")
    honeyguard.add_argument("path", help="repository or directory to scan")
    honeyguard.add_argument("--json", action="store_true",
                             help="print the full scan result as JSON")
    honeyguard.add_argument("--max-files", type=int, default=5000,
                             help="maximum files to inspect (default 5000)")

    evaluate = sub.add_parser(
        "evaluate",
        help="deterministic knowledge utilization, retrieval, and model "
             "calibration reports from an event database and/or JSON cases")
    evaluate.add_argument("--db", help="SQLite event database path")
    evaluate.add_argument("--run-id", help="filter event-based metrics to one run")
    evaluate.add_argument("--retrieval-cases",
                          help="JSON file with a list of {query, bug_class, expected} cases")
    evaluate.add_argument("--ablation-cases",
                          help="JSON file with a list of ablation cases (expected, optional baseline_context)")
    evaluate.add_argument("--k", type=int, default=3, help="top-k for retrieval metrics")
    evaluate.add_argument("--out", help="write the JSON report to this path")

    sec_ace = sub.add_parser(
        "sec-ace",
        help="export the offline Sec-ACE adapter surface and summarize local "
             "retrieval traces or operator-supplied defensive results "
             "(no official Sec-ACE harness or score)")
    sec_ace_sub = sec_ace.add_subparsers(dest="sec_ace_command", required=True)
    sec_ace_surface = sec_ace_sub.add_parser(
        "surface", help="export the knowledge_retrieve schema and worker tools")
    sec_ace_surface.add_argument("--codemode", action="store_true",
                                 help="export the codemode worker schema list")
    sec_ace_surface.add_argument(
        "--source-index",
        help="validate/configure a knowledge source index for the export")
    sec_ace_surface.add_argument("--out", help="write the JSON manifest to this path")
    sec_ace_report = sec_ace_sub.add_parser(
        "report", help="summarize retrieval trace utilization and defensive "
                       "grader results offline")
    sec_ace_report.add_argument("--db", help="SQLite event database path")
    sec_ace_report.add_argument("--run-id", help="filter trace metrics to one run")
    sec_ace_report.add_argument(
        "--defensive-results",
        help="JSON file with family, planned case IDs and graded results")
    sec_ace_report.add_argument("--out", help="write the JSON report to this path")

    records = sub.add_parser("benchmark-records",
                             help="verify or list local benchmark record files")
    rsub = records.add_subparsers(dest="records_command", required=True)
    rverify = rsub.add_parser("verify", help="verify hash chain and result digests")
    rverify.add_argument("path")
    rlist = rsub.add_parser("list", help="list records in a record file")
    rlist.add_argument("path")

    memory = sub.add_parser(
        "memory",
        help="inspect cross-run target memory or manage Git-backed distilled memory (FTS5 BM25)")
    memory.add_argument("--memory-dir", default=None, help="override Git memory directory")
    msub = memory.add_subparsers(dest="memory_command", required=True)
    mshow = msub.add_parser("show", help="show prior-run knowledge for a target")
    mshow.add_argument("target", help="target URL or host to match")
    mshow.add_argument("--db", default="lasr.db", help="SQLite event database path")
    mshow.add_argument("--exclude-run", default="",
                       help="run id to exclude from prior history")
    mshow.add_argument("--max-chars", type=int, default=2500,
                       help="rendered prompt block character cap")
    mshow.add_argument("--json", action="store_true",
                       help="print the raw memory snapshot as JSON")
    add_git_memory_subcommands(msub)

    sessions = sub.add_parser("sessions",
                              help="list hunt runs and inspect resumable state from the event store")
    ssub = sessions.add_subparsers(dest="sessions_command", required=True)
    slist = ssub.add_parser("list", help="list hunt runs in a database")
    slist.add_argument("--db", default="lasr.db", help="SQLite event database path")
    slist.add_argument("--pretty", action="store_true",
                       help="render an aligned table with status, timing, findings, and spend")
    sshow = ssub.add_parser("show", help="show reconstructed state for one run")
    sshow.add_argument("run_id")
    sshow.add_argument("--db", default="lasr.db", help="SQLite event database path")
    scapture = ssub.add_parser(
        "capture",
        help="open headed Camoufox for manual login/MFA and save mode-600 storageState + SPA auth headers",
    )
    scapture.add_argument("--url", required=True, help="login page URL to open")
    scapture.add_argument("--session-id", default="default",
                          help="logical actor session id (e.g. alice, bob)")
    scapture.add_argument("--out", default=None,
                          help="optional path to write mode-0600 storageState JSON")
    scapture.add_argument("--db", default="lasr.db",
                          help="SQLite event DB (used with --run-id to auto-import session)")
    scapture.add_argument("--run-id", default="",
                          help="optional harness run_id to auto-import captured session into")
    scapture.add_argument("--proxy", default=None, help="optional proxy URL")
    scapture.add_argument(
        "--capture-auth-headers", default=None,
        help="comma-separated header names/regexes to capture from SPA requests "
             "(default: authorization,x-auth-token,x-api-key,x-csrf-token,x-xsrf-token)",
    )
    scapture.add_argument("--wait-for-host", default=None,
                          help="non-interactive poll until browser lands on this host")
    scapture.add_argument("--wait-for-url", default=None,
                          help="non-interactive poll until browser URL contains this substring")
    scapture.add_argument("--wait-for-cookie", default=None,
                          help="non-interactive poll until this cookie name is set")
    scapture.add_argument("--wait-for-header", default=None,
                          help="non-interactive poll until this auth header is captured (e.g. Authorization)")
    scapture.add_argument("--timeout", type=float, default=180.0,
                          help="poll timeout in seconds for non-interactive capture (default: 180)")
    scapture.add_argument("--no-stdin", action="store_true",
                          help="never wait on stdin Enter (safe for background shells)")
    scapture.add_argument("--block-url", action="append", default=[],
                          help="glob pattern of URLs to block during capture (repeatable, e.g. '**/*rive.wasm' or '**/unpkg.com/**')")
    scapture.add_argument("--persist-profile", default=None,
                          help="Camoufox persistent profile directory (login state survives across runs)")
    scapture.add_argument("--user-agent", default=None,
                          help="override browser UA (stored and replayed on later HTTP observations)")
    scapture.add_argument("--turnstile-retries", type=int, default=2,
                          help="max auto-reloads when Cloudflare Turnstile fails to load (default: 2)")
    scapture.add_argument("--json", action="store_true", dest="as_json")

    sreimport = ssub.add_parser(
        "reimport",
        help="re-import or replace a persisted harness session profile from storageState JSON",
    )
    sreimport.add_argument("session_id", help="logical actor session id to replace/refresh")
    sreimport.add_argument("--db", default="lasr.db", help="SQLite event DB path")
    sreimport.add_argument("--run-id", required=True, help="harness run_id")
    sreimport.add_argument("--file", default=None,
                           help="optional storageState JSON file to replace session from (omit to re-hydrate existing file)")
    sreimport.add_argument("--json", action="store_true", dest="as_json")

    simp = ssub.add_parser(
        "import-cookies",
        help="import cookies from a Firefox/Camoufox profile cookies.sqlite into a harness run session",
    )
    simp.add_argument("session_id", help="logical actor session id to create/replace")
    simp.add_argument("--db", default="lasr.db", help="SQLite event DB path")
    simp.add_argument("--run-id", required=True, help="harness run_id")
    simp.add_argument("--profile", default=None,
                      help="Firefox/Camoufox profile directory (or path to cookies.sqlite); "
                           "default: <db dir>/browser-<run_id>/browser-profile")
    simp.add_argument("--domains", default="",
                      help="comma-separated domain suffixes to import (default: all cookies)")
    simp.add_argument("--headers-json", default=None,
                      help="optional auth headers JSON (e.g. {\"Authorization\": \"Bearer ...\"})")
    simp.add_argument("--out", default=None,
                      help="also write the imported cookies as storageState JSON to this path")
    simp.add_argument("--json", action="store_true", dest="as_json")

    shealth = ssub.add_parser(
        "health",
        help="inspect persisted session health (hosts, cookie/JWT expiry, last 200 status)",
    )
    shealth.add_argument("--db", default="lasr.db", help="SQLite event DB path")
    shealth.add_argument("--run-id", required=True, help="harness run_id")
    shealth.add_argument("--json", action="store_true", dest="as_json")

    diff = sub.add_parser("diff-identity",
                          help="compute a content-addressed identity for a working-tree diff")
    diff.add_argument("--repo", default=".", help="Git working tree path")
    diff.add_argument("--base", default="HEAD", help="base revision to diff against")
    diff.add_argument("--cached", action="store_true", help="diff staged changes only")

    replay = sub.add_parser("replay", help="replay a saved context selection record")
    replay.add_argument("record", help="path to a context replay JSON record")

    defensive = sub.add_parser(
        "defensive-pack",
        help="build Layer-2 candidate rules from confirmed findings and "
             "validate them (0 false positives) against legitimate traffic")
    defensive.add_argument("--db", default="lasr.db", help="SQLite event/evidence database path")
    defensive.add_argument("--run-id", help="hunt run id (default: latest in the database)")
    defensive.add_argument("--traffic-file",
                           help="JSON list of legitimate traffic objects "
                                "(method, url, headers, body) for 0-FP validation")
    defensive.add_argument("--include-patterns", action="store_true",
                           help="include raw match patterns (query/body/header values) in the pack; "
                                "default export keeps only metadata and pattern digests")
    defensive.add_argument("--out", help="write the defensive pack JSON to this path "
                                         "(default: print to stdout)")

    _add_hunt(sub)
    _add_provider(sub)
    _add_init(sub)
    _add_scope(sub)
    _add_blackboard(sub)
    _add_coverage(sub)
    _add_threat_model(sub)
    _add_coldgraph(sub)
    _add_host_attention(sub)
    _add_launch_groups(sub)
    _add_egress_proxy(sub)
    _add_transparent_egress(sub)
    _add_state_graph(sub)
    _add_chains(sub)
    _add_delivery(sub)
    _add_report(sub)
    _add_usage(sub)
    _add_cleanup(sub)
    _add_skills(sub)
    _add_packs(sub)
    _add_trace_search(sub)
    _add_dashboard(sub)
    _add_steer(sub)
    _add_completion(sub)

    status = sub.add_parser("status", help="print live hunt status JSON")
    status.add_argument("path", nargs="?", default="lasr-status.json",
                        help="status file written by lasr hunt (team mode)")
    status.add_argument("--pretty", action="store_true",
                        help="render an aligned table with status, timing, findings, and spend")

    lab = sub.add_parser("lab", help="serve a loopback local lab target for first hunts")
    lab.add_argument("--host", default="127.0.0.1")
    lab.add_argument("--port", type=int, default=8765)

    safety_lab = sub.add_parser("safety-lab",
                                help="serve the loopback safety lab with harmless fixtures")
    safety_lab.add_argument("--host", default="127.0.0.1")
    safety_lab.add_argument("--port", type=int, default=8766)

    safety_demo = sub.add_parser("safety-demo",
                                 help="run an offline scripted hunt against the safety lab")
    safety_demo.add_argument("--db", default="lasr-safety-demo.db")
    safety_demo.add_argument("--workspace", default=None)

    quickstart = sub.add_parser("quickstart",
                                help="print the beginner path; --demo runs the offline safety demo")
    quickstart.add_argument("--demo", action="store_true",
                            help="also run the offline safety demo")
    quickstart.add_argument("--db", default="lasr-safety-demo.db")

    opplan = sub.add_parser(
        "opplan", help="validate an OPPLAN DAG and show readiness/status")
    opplan.add_argument("--file", required=True, help="OPPLAN JSON file path")
    opplan.add_argument("--json", action="store_true", help="emit JSON")

    migrations = sub.add_parser(
        "migrations", help="inspect SQLite schema migrations")
    msub = migrations.add_subparsers(dest="migrations_command", required=True)
    mstatus = msub.add_parser(
        "status", help="show applied/pending migrations without mutating the db")
    mstatus.add_argument("--db", default="lasr.db", help="SQLite database path")
    mstatus.add_argument("--json", action="store_true", help="emit JSON")

    vulnintel = sub.add_parser(
        "vulnintel", help="offline vulnerability intelligence enrichment (KEV/EPSS/GHSA)")
    vsub = vulnintel.add_subparsers(dest="vulnintel_command", required=True)
    venrich = vsub.add_parser("enrich", help="merge GHSA advisories with KEV/EPSS")
    venrich.add_argument("--ghsa", required=True,
                         help="GHSA advisories JSON file (list)")
    venrich.add_argument("--kev", help="CISA KEV catalog JSON file")
    venrich.add_argument("--epss", help="EPSS scores CSV file")
    venrich.add_argument("--json", action="store_true", help="emit JSON")

    add_vault_parser(sub)
    add_imap_parser(sub)
    add_xss_scan_parser(sub)
    add_xss_eval_parser(sub)
    add_xss_gui_parser(sub)
    add_harness_parser(sub)
    add_access_graph_parser(sub)
    add_asset_graph_parser(sub)
    add_oob_parser(sub)
    add_attack_catalog_parser(sub)
    add_triage_parser(sub)
    add_campaign_parser(sub)
    add_research_parser(sub)
    add_concurrency_parser(sub)
    add_workflow_parser(sub)
    add_diff_oracle_parser(sub)
    add_surface_diff_parser(sub)
    add_replay_matrix_parser(sub)
    add_auth_audit_parser(sub)
    add_ws_observe_parser(sub)
    add_poc_packager_parser(sub)
    add_edge_audit_parsers(sub)
    add_js_audit_parser(sub)
    add_probe_recipe_parser(sub)
    add_lead_correlator_parser(sub)
    _add_soak_parser(sub)
    add_schema_audit_parser(sub)
    add_compliance_audit_parser(sub)
    add_hygiene_audit_parser(sub)
    add_exploit_parser(sub)
    add_source_audit_parser(sub)
    add_component_matcher_parser(sub)
    add_kill_switch_subcommand(sub)
    add_lessons_subcommand(sub)
    add_write_restore_subcommand(sub)
    add_access_benchmark_subcommand(sub)

    captcha = sub.add_parser(
        "captcha",
        help="Self-Complete Captcha lane (reCAPTCHA): detect, mint a token, "
             "probe enforcement, or solve an audio challenge offline")
    csub = captcha.add_subparsers(dest="captcha_command", required=True)
    cdetect = csub.add_parser(
        "detect", help="fetch one URL and report reCAPTCHA shape")
    cdetect.add_argument("--url", required=True, help="absolute http(s) URL")
    cdetect.add_argument("--timeout", type=float, default=30.0,
                         help="per-request timeout in seconds")
    cmint = csub.add_parser(
        "mint", help="mint a token in Camoufox and store it in the vault")
    cmint.add_argument("--url", required=True, help="page URL holding the widget")
    cmint.add_argument("--sitekey", help="sitekey; detected from the page when omitted")
    cmint.add_argument("--action-name", help="reCAPTCHA action (enterprise/v3)")
    cmint.add_argument("--version", choices=["", "v2", "v3", "enterprise"],
                       default="", help="widget version override")
    cmint.add_argument("--wait-seconds", type=float, default=5.0,
                       help="wait after navigation before minting")
    cprobe = csub.add_parser(
        "probe", help="run the enforcement matrix and print only hashes")
    cprobe.add_argument("--url", required=True, help="protected endpoint URL")
    cprobe.add_argument("--method", default="POST", help="HTTP method for submissions")
    cprobe.add_argument("--body-template",
                        help="JSON or form body with {{token}}; default is a JSON field")
    cprobe.add_argument("--field", default="g-recaptcha-response",
                        help="body field that carries the token")
    cprobe.add_argument("--success-marker", action="append", default=[],
                        help="body marker that means accepted (repeatable)")
    cprobe.add_argument("--identity", help="operator identity name")
    cprobe.add_argument("--mismatch-token", help="token minted for a different action")
    cprobe.add_argument("--expired-token", help="token past its TTL")
    cprobe.add_argument("--no-mint", action="store_true",
                        help="skip the Camoufox mint step and use the vault only")
    caudio = csub.add_parser(
        "solve-audio", help="solve an audio challenge with a local STT model")
    caudio.add_argument("--sitekey", required=True, help="reCAPTCHA sitekey")
    caudio.add_argument("--version", choices=["", "v2", "enterprise"],
                        default="", help="widget version")
    caudio.add_argument("--model", default="",
                        help="STT model name (default LASR_STT_MODEL or 'small.en')")
    caudio.add_argument("--attempts", type=int, default=3,
                        help="challenge reload attempts")
    caudio.add_argument("--reveal", action="store_true",
                        help="print the token (off by default; it is a credential)")
    cgrid = csub.add_parser(
        "grid", help="slice an image-grid challenge (e.g. 'Select all squares "
                     "with curtains') into tiles, score them offline and return "
                     "click coordinates")
    cgrid.add_argument("--image", required=True,
                       help="path to the challenge image (PNG/JPEG)")
    cgrid.add_argument("--rows", type=int, default=None,
                       help="grid rows (default 3, or parsed from --prompt)")
    cgrid.add_argument("--cols", type=int, default=None,
                       help="grid columns (default 3, or parsed from --prompt)")
    cgrid.add_argument("--prompt", default="",
                       help="challenge wording, e.g. 'Select all squares with curtains'")
    cgrid.add_argument("--scores", default=None,
                       help="per-tile scores: comma list or JSON list")
    cgrid.add_argument("--scores-json", default=None,
                       help="path to a JSON file holding the per-tile scores")
    cgrid.add_argument("--threshold", type=float, default=0.5,
                       help="select tiles with score >= threshold")
    cgrid.add_argument("--select", default=None,
                       help="manual tile indices to click, e.g. 0,4,8")
    cgrid.add_argument("--solver-cmd", default=None,
                       help="external offline solver invoked as '<cmd> tile0.png ...' "
                            "printing a JSON list of per-tile scores")
    cgrid.add_argument("--solver-timeout", type=float, default=60.0)
    cgrid.add_argument("--out", default=None,
                       help="directory to write the tile PNG files into")
    cgrid.add_argument("--max-tiles", type=int, default=None,
                       help="cap the number of selected tiles (highest scores first)")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.command in (None, "tui"):
        raise SystemExit(run_home_tui())
    if args.command == "doctor":
        raise SystemExit(run_doctor(json_mode=args.json))
    if args.command == "completion":
        print(generate_completion(parser, args.shell), end="")
        return
    if args.command in ("xss-scan", "xss"):
        raise SystemExit(cmd_xss_scan(args))
    elif args.command == "xss-eval":
        raise SystemExit(cmd_xss_eval(args))
    elif args.command == "xss-gui":
        raise SystemExit(cmd_xss_gui(args))
    elif args.command == "harness":
        cmd_harness(args)
    elif args.command == "access-graph":
        cmd_access_graph(args)
    elif args.command == "asset-graph":
        cmd_asset_graph(args)
    elif args.command == "oob":
        cmd_oob(args)
    elif args.command == "attack-catalog":
        cmd_attack_catalog(args)
    elif args.command == "triage":
        cmd_triage(args)
    elif args.command == "campaign":
        cmd_campaign(args)
    elif args.command == "research":
        cmd_research(args)
    elif args.command == "race-check":
        cmd_concurrency(args)
    elif args.command == "workflow-check":
        cmd_workflow(args)
    elif args.command == "diff-oracle":
        cmd_diff_oracle(args)
    elif args.command == "surface-diff":
        cmd_surface_diff(args)
    elif args.command == "replay-matrix":
        cmd_replay_matrix(args)
    elif args.command == "auth-audit":
        cmd_auth_audit(args)
    elif args.command == "ws-observe":
        cmd_ws_observe(args)
    elif args.command == "poc-package":
        cmd_poc_package(args)
    elif args.command == "graphql-audit":
        cmd_graphql_audit(args)
    elif args.command == "cache-audit":
        cmd_cache_audit(args)
    elif args.command == "js-audit":
        cmd_js_audit(args)
    elif args.command == "probe-recipe":
        cmd_probe_recipe(args)
    elif args.command == "correlate-leads":
        cmd_correlate_leads(args)
    elif args.command == "soak":
        raise SystemExit(cmd_soak(args))
    elif args.command == "schema-audit":
        cmd_schema_audit(args)
    elif args.command == "compliance-audit":
        cmd_compliance_audit(args)
    elif args.command == "hygiene-audit":
        cmd_hygiene_audit(args)
    elif args.command == "exploit":
        cmd_exploit(args)
    elif args.command == "source-audit":
        cmd_source_audit(args)
    elif args.command == "match-components":
        cmd_match_components(args)
    elif args.command == "kill-switch":
        cmd_kill_switch(args)
    elif args.command == "lessons":
        cmd_lessons(args)
    elif args.command == "write-restore-check":
        cmd_write_restore(args)
    elif args.command == "benchmark-access":
        cmd_access_benchmark(args)
    elif args.command == "demo":
        run_demo(args.db, args.token_budget)
    elif args.command == "benchmark":
        from .benchmark import run_benchmark
        from .benchmark_records import record_benchmark
        result = run_benchmark(args.token_budget)
        print(json.dumps(result, indent=2, sort_keys=True))
        if args.record:
            record = record_benchmark(result, args.record, label=args.label,
                                      notes=args.notes)
            print(f"Recorded benchmark: {args.record} "
                  f"(record_hash={record['record_hash']})", file=sys.stderr)
    elif args.command == "hunt-benchmark":
        from .benchmark_records import record_benchmark
        from .hunt_benchmark import hunt_benchmark_json, run_hunt_benchmark
        result = run_hunt_benchmark(
            case_ids=args.cases, outcome_path=args.outcome_store)
        print(hunt_benchmark_json(result))
        if args.record:
            record = record_benchmark(result, args.record, label=args.label,
                                      notes=args.notes)
            print(f"Recorded benchmark: {args.record} "
                  f"(record_hash={record['record_hash']})", file=sys.stderr)
    elif args.command == "lab-eval":
        from .hunt_benchmark import run_lab_eval
        result = run_lab_eval(
            args.lab, case_ids=args.cases,
            outcome_path=args.outcome_store, timeout=args.timeout)
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.command == "waf-bench":
        from .waf_benchmark import run_waf_benchmark
        result = run_waf_benchmark()
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.command == "waf-live":
        from .waf_benchmark import probe_live_waf
        result = probe_live_waf(
            args.url, timeout=args.timeout, use_browser=not args.no_browser)
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.command == "waf-evasion":
        from .waf_evasion import cmd_waf_evasion
        raise SystemExit(cmd_waf_evasion(args))
    elif args.command == "mcp-client":
        from .mcp_client import cmd_mcp_client
        raise SystemExit(cmd_mcp_client(args))
    elif args.command == "honeyguard":
        from .honeyguard import scan_honeyguard
        try:
            report = scan_honeyguard(args.path, max_files=args.max_files)
        except (OSError, ValueError) as exc:
            print(f"lasr honeyguard: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        elif report["findings"]:
            print(f"honeyguard: BLOCKED ({len(report['findings'])} finding(s), "
                  f"{report['scanned_files']} files scanned)")
            for item in report["findings"]:
                print(f"  {item['severity']} {item['kind']} {item['path']}: "
                      f"{item['reason']}")
        else:
            print(f"honeyguard: clean ({report['scanned_files']} files scanned)")
        if report["blocked"]:
            raise SystemExit(1)
    elif args.command == "captcha":
        from .captcha_cli import run_captcha_command
        run_captcha_command(args)
    elif args.command == "evaluate":
        from .knowledge import SourceIndex
        from .knowledge_evaluation import (citation_metrics, knowledge_ablation,
                                           retrieval_metrics)
        from .model_evaluation import abstention_summary, calibration_report
        if not (args.db or args.retrieval_cases or args.ablation_cases):
            print("lasr evaluate: pass --db and/or --retrieval-cases/--ablation-cases",
                  file=sys.stderr)
            raise SystemExit(2)
        eval_report: dict[str, object] = {"run_id": args.run_id or ""}
        if args.db:
            store = EventStore(args.db)
            try:
                eval_report["knowledge_evaluation"] = citation_metrics(
                    store, args.run_id)
                eval_report["model_evaluation"] = calibration_report(
                    store, args.run_id)
                eval_report["abstention"] = abstention_summary(store, args.run_id)
            finally:
                store.close()
        if args.retrieval_cases:
            cases = json.loads(Path(args.retrieval_cases).read_text(encoding="utf-8"))
            eval_report["retrieval"] = retrieval_metrics(
                SourceIndex.load_curated(), cases, k=args.k)
        if args.ablation_cases:
            cases = json.loads(Path(args.ablation_cases).read_text(encoding="utf-8"))
            eval_report["ablation"] = knowledge_ablation(
                cases, index=SourceIndex.load_curated())
        payload = json.dumps(eval_report, indent=2, sort_keys=True)
        if args.out:
            Path(args.out).write_text(payload + "\n", encoding="utf-8")
        print(payload)
    elif args.command == "sec-ace":
        from .defensive_results import summarize_defensive_payload
        from .sec_ace_adapter import (adapter_surface_manifest,
                                      retrieval_utilization_summary)
        if args.sec_ace_command == "surface":
            source_index_configured = False
            if args.source_index:
                from .knowledge import SourceIndex
                try:
                    SourceIndex.load(args.source_index)
                except (OSError, ValueError) as exc:
                    print(f"lasr sec-ace surface: {exc}", file=sys.stderr)
                    raise SystemExit(2) from exc
                source_index_configured = True
            sec_ace_payload: dict[str, Any] = adapter_surface_manifest(
                codemode=args.codemode,
                source_index_configured=source_index_configured)
        else:
            if not args.db and not args.defensive_results:
                print("lasr sec-ace report: pass --db and/or "
                      "--defensive-results", file=sys.stderr)
                raise SystemExit(2)
            sec_ace_payload = {
                "schema_version": 1,
                "official_harness_vendored": False,
                "official_score_claimed": False,
                "note": ("Offline Sec-ACE adapter summary from local traces "
                         "and operator-supplied defensive results; no "
                         "official Sec-ACE harness or score is involved."),
            }
            try:
                if args.db:
                    store = EventStore(args.db)
                    try:
                        sec_ace_payload["retrieval_utilization"] = (
                            retrieval_utilization_summary(store, args.run_id))
                    finally:
                        store.close()
                if args.defensive_results:
                    raw = json.loads(Path(args.defensive_results).read_text(
                        encoding="utf-8"))
                    sec_ace_payload["defensive_summary"] = (
                        summarize_defensive_payload(raw))
            except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
                print(f"lasr sec-ace report: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
        rendered = json.dumps(sec_ace_payload, indent=2, sort_keys=True)
        if args.out:
            Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
    elif args.command == "benchmark-records":
        from .benchmark_records import load_records, verify_records
        if args.records_command == "verify":
            report = verify_records(args.path)
            print(json.dumps(report, indent=2, sort_keys=True))
            if not report["valid"]:
                raise SystemExit(1)
        else:
            print(json.dumps(load_records(args.path), indent=2, sort_keys=True))
    elif args.command == "memory":
        if args.memory_command == "show":
            from .target_memory import (load_target_memory, render_target_memory,
                                        target_memory_json)
            store = EventStore(args.db)
            try:
                memory_snapshot = load_target_memory(store, [args.target],
                                                     exclude_run_id=args.exclude_run)
                if args.json:
                    print(target_memory_json(memory_snapshot))
                else:
                    block = render_target_memory(
                        memory_snapshot, max_chars=max(200, int(args.max_chars)))
                    print(block or f"No prior runs found for {args.target}")
            finally:
                store.close()
        else:
            cmd_memory(args)
    elif args.command == "sessions":
        from .sessions import capture_interactive_session, list_runs, load_run_state
        if args.sessions_command == "capture":
            try:
                cap = capture_interactive_session(
                    url=args.url,
                    session_id=args.session_id,
                    out_path=args.out,
                    db_path=args.db if args.run_id else None,
                    run_id=args.run_id or None,
                    proxy_url=args.proxy,
                    capture_auth_headers=getattr(args, "capture_auth_headers", None),
                    wait_for_host=getattr(args, "wait_for_host", None),
                    wait_for_url=getattr(args, "wait_for_url", None),
                    wait_for_cookie=getattr(args, "wait_for_cookie", None),
                    wait_for_header=getattr(args, "wait_for_header", None),
                    timeout_seconds=float(getattr(args, "timeout", 180.0)),
                    non_interactive=bool(getattr(args, "no_stdin", False)),
                    block_urls=list(getattr(args, "block_url", []) or []),
                    persist_profile=getattr(args, "persist_profile", None),
                    user_agent=getattr(args, "user_agent", None),
                    turnstile_retries=int(getattr(args, "turnstile_retries", 2)),
                )
            except Exception as exc:
                print(f"lasr sessions capture: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            if getattr(args, "as_json", False):
                print(json.dumps(cap, indent=2, sort_keys=True))
            else:
                print(
                    f"Captured session '{cap['session_id']}': "
                    f"{cap['cookie_count']} cookie(s), "
                    f"{cap.get('captured_header_count', 0)} auth header(s), "
                    f"{len(cap['local_storage_keys'])} localStorage key(s)"
                )
                if cap["saved_path"]:
                    print(f"  saved: {cap['saved_path']} (mode 0600)")
                if cap["imported_to_run"]:
                    print(f"  imported to run: {cap['imported_to_run']}")
            return
        if args.sessions_command == "import-cookies":
            from .traffic_replay import TrafficReplayError, import_firefox_cookies
            from .harness import HarnessAdapter
            domains = [d.strip() for d in str(args.domains or "").split(",") if d.strip()]
            headers = json.loads(args.headers_json) if args.headers_json else None
            if headers is not None and not isinstance(headers, dict):
                print("lasr sessions import-cookies: --headers-json must be a JSON object", file=sys.stderr)
                raise SystemExit(2)
            profile_path = args.profile or str(
                Path(args.db).expanduser().resolve().parent
                / f"browser-{args.run_id}" / "browser-profile"
            )
            try:
                parsed = import_firefox_cookies(profile_path, domains=domains or None)
            except TrafficReplayError as exc:
                print(f"lasr sessions import-cookies: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            if args.out:
                out_path = Path(args.out).expanduser()
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(
                    json.dumps({"cookies": parsed["cookies"]}, indent=2),
                    encoding="utf-8")
                try:
                    os.chmod(out_path, 0o600)
                except OSError:
                    pass
            store = EventStore(args.db)
            try:
                adapter = HarnessAdapter(store)
                try:
                    res = adapter.import_session(
                        run_id=args.run_id,
                        session_id=args.session_id,
                        cookies=parsed["cookies"],
                        headers=headers or None,
                        replace=True,
                    )
                    if getattr(args, "as_json", False):
                        print(json.dumps(res, indent=2, sort_keys=True))
                    else:
                        prof = res.get("session_profile") or {}
                        print(
                            f"Imported {parsed['count']} cookie(s) from {parsed['source']} "
                            f"into session '{args.session_id}' of run '{args.run_id}' "
                            f"(domains: {', '.join(parsed['domains'][:8]) or '-'}; "
                            f"session cookies stored: {prof.get('cookie_count', parsed['count'])})"
                        )
                finally:
                    adapter.close()
            except Exception as exc:
                print(f"lasr sessions import-cookies: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            finally:
                store.close()
            return
        if args.sessions_command == "reimport":
            from .harness import HarnessAdapter
            store = EventStore(args.db)
            try:
                adapter = HarnessAdapter(store)
                try:
                    if args.file:
                        res = adapter.import_session(
                            run_id=args.run_id,
                            session_id=args.session_id,
                            storage_state=str(Path(args.file).expanduser()),
                            replace=True,
                        )
                    else:
                        pstore = adapter._session_profile_store(args.run_id)
                        if pstore is None or pstore.get_profile(args.session_id) is None:
                            raise ValueError(
                                f"session {args.session_id!r} not found for run {args.run_id!r}; pass --file"
                            )
                        prof = pstore.get_profile(args.session_id)
                        res = adapter.import_session(
                            run_id=args.run_id,
                            session_id=args.session_id,
                            headers=dict(prof.get("headers") or {}),
                            cookies=list(prof.get("cookies") or ()),
                            replace=True,
                        )
                    if getattr(args, "as_json", False):
                        print(json.dumps(res, indent=2, sort_keys=True))
                    else:
                        prof_d = res.get("session_profile") or {}
                        print(
                            f"Reimported session '{args.session_id}' into run '{args.run_id}': "
                            f"{prof_d.get('cookie_count', 0)} cookie(s), "
                            f"{len(prof_d.get('headers') or {})} header(s)"
                        )
                finally:
                    adapter.close()
            except Exception as exc:
                print(f"lasr sessions reimport: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            finally:
                store.close()
            return
        if args.sessions_command == "health":
            from .harness import HarnessAdapter
            store = EventStore(args.db)
            try:
                adapter = HarnessAdapter(store)
                try:
                    st = adapter.status(args.run_id)
                    health = st.get("session_health") or []
                    if getattr(args, "as_json", False):
                        print(json.dumps({"run_id": args.run_id, "sessions": health}, indent=2, sort_keys=True))
                    else:
                        if not health:
                            print(f"No persisted sessions for run '{args.run_id}'.")
                        for item in health:
                            state_lbl = "EXPIRED" if item.get("expired") else "ok"
                            print(
                                f"  {item['session_id']}: {state_lbl} | hosts={item.get('hosts')} | "
                                f"cookies={item.get('cookie_count')} | headers={item.get('header_names')} | "
                                f"nearest_expiry={item.get('nearest_expiry_iso') or 'session'} | "
                                f"last_status={item.get('last_http_status')} | last_200={item.get('last_200_at') or 'none'}"
                            )
                finally:
                    adapter.close()
            except Exception as exc:
                print(f"lasr sessions health: {exc}", file=sys.stderr)
                raise SystemExit(2) from exc
            finally:
                store.close()
            return
        store = EventStore(args.db)
        try:
            if args.sessions_command == "list":
                if getattr(args, "pretty", False):
                    print(format_sessions_pretty(collect_pretty_sessions(store)))
                else:
                    print(json.dumps(list_runs(store), indent=2, sort_keys=True))
            else:
                print(json.dumps(load_run_state(store, args.run_id),
                                 indent=2, sort_keys=True))
        except ValueError as exc:
            print(f"lasr sessions: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        finally:
            store.close()
    elif args.command == "diff-identity":
        from .diff_identity import working_tree_diff_identity
        try:
            identity = working_tree_diff_identity(
                args.repo, args.base, cached=args.cached)
        except ValueError as exc:
            print(f"lasr diff-identity: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(json.dumps(identity.to_dict(), indent=2, sort_keys=True))
    elif args.command == "safety-lab":
        from .safety_lab import serve_safety_lab
        serve_safety_lab(args.host, args.port)
    elif args.command == "safety-demo":
        from .safety_lab import run_safety_demo
        print(json.dumps(run_safety_demo(args.db, args.workspace),
                         indent=2, sort_keys=True))
    elif args.command == "opplan":
        from .opplan import OPPlan, PlanError
        try:
            raw_plan = json.loads(Path(args.file).read_text(encoding="utf-8"))
            opplan_plan = OPPlan.from_dict(raw_plan)
        except (OSError, json.JSONDecodeError, PlanError) as exc:
            print(f"lasr opplan: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        opplan_payload = opplan_plan.to_dict()
        if args.json:
            print(json.dumps(opplan_payload, indent=2, sort_keys=True))
            return
        opplan_counts = opplan_payload["counts"]
        print(f"OPPLAN: {opplan_payload['title'] or '(untitled)'}")
        print("Counts: " + ", ".join(
            f"{name}={opplan_counts[name]}" for name in (
                "pending", "running", "done", "failed", "blocked")))
        print("Ready: " + (", ".join(opplan_payload["ready"]) or "(none)"))
        if opplan_payload["failed"]:
            print("Failed: " + ", ".join(opplan_payload["failed"]))
        if opplan_payload["blocked"]:
            print("Blocked: " + ", ".join(opplan_payload["blocked"]))
    elif args.command == "migrations":
        from .migrations import migration_status
        from .store import SCHEMA_VERSION, STORE_MIGRATIONS
        migration_info = migration_status(args.db, STORE_MIGRATIONS,
                                          expected_version=SCHEMA_VERSION)
        if args.json:
            print(json.dumps(migration_info, indent=2, sort_keys=True))
        else:
            print(f"Database: {args.db}")
            print("Applied: " + (", ".join(
                f"{item['version']}:{item['name']}"
                for item in migration_info["applied"]) or "(none)"))
            print("Pending: " + (", ".join(
                str(version) for version in migration_info["pending"]) or "(none)"))
            print(f"Schema version: {migration_info['current_schema_version']} "
                  f"(expected {migration_info['expected_schema_version']})")
            print("Status: up to date" if migration_info["up_to_date"]
                  else "Status: migrations pending")
    elif args.command == "vulnintel":
        from .vulnintel import (VulnIntelError, enrich, load_epss,
                                load_ghsa, load_kev)
        try:
            advisories = load_ghsa(args.ghsa)
            kev = load_kev(args.kev) if args.kev else {}
            epss = load_epss(args.epss) if args.epss else {}
            vuln_records = enrich(advisories, kev=kev, epss=epss)
        except (VulnIntelError, OSError, json.JSONDecodeError) as exc:
            print(f"lasr vulnintel: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        vuln_payload = {"schema_version": 1, "count": len(vuln_records),
                        "vulnerabilities": vuln_records}
        if args.json:
            print(json.dumps(vuln_payload, indent=2, sort_keys=True))
        else:
            print(f"Vulnerabilities: {vuln_payload['count']}")
            for record in vuln_records:
                print(
                    f"  {record['ghsa']} {record['cve'] or '-'} "
                    f"priority={record['priority_score']:.2f} "
                    f"kev={record['kev']} epss={record['epss']} "
                    f"cvss={record['cvss_score']}")
    elif args.command == "quickstart":
        print("LASR beginner path:")
        print("  1. lasr init --smoke        configure a provider and run the offline smoke hunt")
        print("  2. lasr safety-demo         offline scripted hunt against the loopback safety lab")
        print("  3. lasr safety-lab          serve harmless loopback fixtures on 127.0.0.1:8766")
        print("  4. lasr hunt --target http://127.0.0.1:8766 --goal \"Recon the safety lab\"")
        print("  5. lasr dashboard --db lasr.db    live loopback dashboard while a hunt runs")
        print("  6. lasr sessions list --db lasr.db   inspect runs; resume with lasr hunt --resume RUN_ID")
        if args.demo:
            from .safety_lab import run_safety_demo
            print(json.dumps(run_safety_demo(args.db), indent=2, sort_keys=True))
    elif args.command == "replay":
        plan = replay_context(args.record, ContextCompiler())
        print(f"Replay matched: {len(plan.selected)} selected, {len(plan.omitted_ids)} omitted, {plan.estimated_tokens} estimated tokens")
    elif args.command == "defensive-pack":
        traffic = load_traffic_file(args.traffic_file) if args.traffic_file else []
        store = EventStore(args.db)
        try:
            pack = build_defensive_pack(store, args.run_id,
                                        legitimate_traffic=traffic,
                                        include_patterns=args.include_patterns)
            store.append("defensive.pack_built", {
                "run_id": pack.get("run_id") or args.run_id or "",
                "summary": pack["summary"],
                "traffic_file": bool(args.traffic_file)})
        finally:
            store.close()
        if args.out:
            write_defensive_pack(pack, args.out)
            print(f"Defensive pack: {pack['summary']['candidates']} candidates, "
                  f"{pack['summary']['rules_emitted']} rules emitted -> {args.out}")
        else:
            print(json.dumps(pack, indent=2, sort_keys=True))
    elif args.command == "status":
        try:
            raw_status = Path(args.path).read_text(encoding="utf-8")
            if getattr(args, "pretty", False):
                parsed_status = json.loads(raw_status)
                if not isinstance(parsed_status, dict):
                    raise ValueError("status file must contain a JSON object")
                print(format_status_pretty(parsed_status))
            else:
                print(raw_status)
        except (OSError, ValueError) as exc:
            print(f"lasr status: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
    elif args.command == "provider":
        _cmd_provider(args)
    elif args.command == "init":
        _cmd_init(args)
    elif args.command == "scope":
        _cmd_scope(args)
    elif args.command == "blackboard":
        _cmd_blackboard(args)
    elif args.command == "coverage":
        _cmd_coverage(args)
    elif args.command == "threat-model":
        _cmd_threat_model(args)
    elif args.command == "coldgraph":
        _cmd_coldgraph(args)
    elif args.command == "host-attention":
        _cmd_host_attention(args)
    elif args.command == "launch-groups":
        _cmd_launch_groups(args)
    elif args.command == "egress-proxy":
        raise SystemExit(_cmd_egress_proxy(args))
    elif args.command == "transparent-egress":
        raise SystemExit(_cmd_transparent_egress(args))
    elif args.command == "bundle":
        raise SystemExit(_cmd_bundle(args))
    elif args.command == "state-graph":
        _cmd_state_graph(args)
    elif args.command == "chains":
        _cmd_chains(args)
    elif args.command == "delivery":
        _cmd_delivery(args)
    elif args.command == "report":
        _cmd_report(args)
    elif args.command == "usage":
        _cmd_usage(args)
    elif args.command == "cleanup":
        _cmd_cleanup(args)
    elif args.command == "skills":
        _cmd_skills(args)
    elif args.command == "packs":
        _cmd_packs(args)
    elif args.command == "trace-search":
        _cmd_trace_search(args)
    elif args.command == "dashboard":
        _cmd_dashboard(args)
    elif args.command == "steer":
        _cmd_steer(args)
    elif args.command == "vault":
        cmd_vault(args)
    elif args.command == "imap":
        cmd_imap(args)
    elif args.command == "lab":
        from .local_lab import serve_lab
        serve_lab(args.host, args.port)
    elif args.command == "hunt":
        explain_mode = bool(
            getattr(args, "explain", False)
            or getattr(args, "explain_json", False)
        )
        try:
            config, extra_headers, secret_header_names, goal_set = _prepare_hunt_config(
                args,
                allow_missing_goal=explain_mode,
                dry_run=explain_mode,
            )
            if explain_mode:
                explain_plan = build_hunt_explain_plan(
                    args,
                    config,
                    extra_headers=extra_headers,
                    secret_header_names=secret_header_names,
                    goal_set=goal_set,
                )
                if getattr(args, "explain_json", False):
                    print(json.dumps(explain_plan, indent=2))
                else:
                    print(format_hunt_explain(explain_plan))
                return
            reviewer_enabled = config.reviewer_enabled
            fallback_spec = resolve_fallback_provider(args)
            fallback_provider = (_provider_from_spec(fallback_spec, args.llm_timeout)
                                 if fallback_spec is not None else None)
            store = EventStore(args.db)
            summary: Any = None
            try:
                if args.mode == "single":
                    spec = resolve_provider_for_role("worker", args)
                    provider = _provider_from_spec(spec, args.llm_timeout)
                    reviewer_provider = None
                    if reviewer_enabled:
                        reviewer_spec = resolve_reviewer_provider(args, spec)
                        if not reviewer_spec.model:
                            raise ValueError(
                                "no model configured for the reviewer. Pass "
                                "--reviewer-model or --model, or set LASR_REVIEWER_MODEL.")
                        reviewer_provider = _provider_from_spec(
                            reviewer_spec, args.llm_timeout)
                    summary = HuntEngine(
                        provider, store, config,
                        reviewer_provider=reviewer_provider,
                        fallback_provider=fallback_provider).run()
                else:
                    planner_spec, worker_spec = resolve_hunt_providers(args)
                    planner = _provider_from_spec(planner_spec, args.llm_timeout)
                    worker = _provider_from_spec(worker_spec, args.llm_timeout)
                    worker_specs = resolve_worker_specs(args, worker_spec)
                    worker_providers = [worker]
                    for extra_spec in worker_specs[1:]:
                        worker_providers.append(
                            _provider_from_spec(extra_spec, args.llm_timeout))
                    profile_providers = {
                        spec.profile_name: provider
                        for spec, provider in zip(worker_specs, worker_providers)
                        if getattr(spec, "profile_name", "")
                    }
                    specialist_providers = {}
                    for expert_name, expert_spec in resolve_specialist_specs(
                            args).items():
                        provider = profile_providers.get(
                            getattr(expert_spec, "profile_name", ""))
                        if provider is None:
                            provider = _provider_from_spec(
                                expert_spec, args.llm_timeout)
                        specialist_providers[expert_name] = provider
                    reviewer_provider = None
                    if reviewer_enabled:
                        reviewer_spec = resolve_reviewer_provider(args, worker_spec)
                        if not reviewer_spec.model:
                            raise ValueError(
                                "no model configured for the reviewer. Pass "
                                "--reviewer-model or --model, or set LASR_REVIEWER_MODEL.")
                        reviewer_provider = _provider_from_spec(
                            reviewer_spec, args.llm_timeout)
                    summary = TeamEngine(
                        planner, worker, store, config,
                        reviewer_provider=reviewer_provider,
                        fallback_provider=fallback_provider,
                        worker_providers=worker_providers,
                        specialist_providers=specialist_providers).run()
            finally:
                store.close()
        except ValueError as exc:
            print(f"lasr hunt: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(json.dumps(summary.to_dict(), indent=2))
        for warning in getattr(summary, "warnings", None) or []:
            print(f"lasr hunt: warning: {warning}", file=sys.stderr)
        if summary.status == "error":
            raise SystemExit(1)


if __name__ == "__main__":
    main()
