from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .benchmark import benchmark_json
from .context import ContextCompiler
from .demo import run_demo
from .engine import HuntConfig, HuntEngine
from .llm import OpenAICompatibleProvider
from .replay import replay_context
from .store import EventStore
from .team import TeamEngine


def _add_hunt(sub: argparse._SubParsersAction) -> None:
    hunt = sub.add_parser(
        "hunt", help="run an autonomous hunt against an in-scope target",
        description="Autonomous security research loop. Scope is an explicit host "
                    "allowlist; every HTTP request carries the identification header. "
                    "LLM config comes from LASR_LLM_BASE_URL / LASR_LLM_API_KEY / "
                    "LASR_LLM_MODEL unless flags override.")
    hunt.add_argument("--target", help="target URL; its host enters the scope allowlist")
    hunt.add_argument("--scope", action="append", default=[],
                      help="extra in-scope host or *.wildcard (repeatable, comma lists ok)")
    hunt.add_argument("--goal", required=True, help="hunt goal for the agent")
    hunt.add_argument("--db", default="lasr.db", help="SQLite event/evidence database path")
    hunt.add_argument("--workspace", help="per-run workspace dir (default lasr-runs/<run_id>)")
    hunt.add_argument("--identify", default="X-Bug-Bounty: Ini-Amin",
                      help="identification header always sent, 'Name: value'")
    hunt.add_argument("--mode", choices=["team", "single"], default="team",
                      help="team = planner/worker split (default); single = v1 loop")
    hunt.add_argument("--workers", type=int, default=2, help="parallel workers in team mode")
    hunt.add_argument("--max-rounds", type=int, default=10, help="planner rounds in team mode")
    hunt.add_argument("--model", help="LLM model (default LASR_LLM_MODEL)")
    hunt.add_argument("--planner-model",
                      help="planner model (default LASR_PLANNER_MODEL, then --model/LASR_LLM_MODEL)")
    hunt.add_argument("--worker-model",
                      help="worker model (default LASR_WORKER_MODEL, then --model/LASR_LLM_MODEL)")
    hunt.add_argument("--base-url", help="OpenAI-compatible base URL (default LASR_LLM_BASE_URL)")
    hunt.add_argument("--llm-timeout", type=float, help="per-call LLM timeout seconds (default 120)")
    hunt.add_argument("--max-steps", type=int, default=50,
                      help="single mode: total steps; team mode: steps per intent")
    hunt.add_argument("--max-llm-calls", type=int)
    hunt.add_argument("--max-tool-calls", type=int, default=200)
    hunt.add_argument("--max-tool-calls-per-intent", type=int, default=25,
                      help="team mode: tool calls one worker may spend on one intent "
                           "before it must wrap up and report back")
    hunt.add_argument("--max-browser-tabs", type=int, default=8,
                      help="cap on open tabs in the one shared Camoufox browser")
    hunt.add_argument("--timeout", type=float, default=1800.0, help="wall-clock budget seconds")
    hunt.add_argument("--status-file", help="live status JSON path (team mode; "
                      "default <workspace>/lasr-status.json)")
    hunt.add_argument("--codemode", choices=["on", "off"], default=None,
                      help="execute_code tool for workers (default on, "
                           "or LASR_CODEMODE env; off is the baseline)")
    hunt.add_argument("--codemode-max-inner-calls", type=int, default=50,
                      help="cap on inner tool calls per execute_code script")


def resolve_role_models(args: argparse.Namespace) -> tuple[str, str]:
    """Planner/worker model routing: role flag > role env > --model > LASR_LLM_MODEL."""
    base = args.model or os.environ.get("LASR_LLM_MODEL", "")
    planner = args.planner_model or os.environ.get("LASR_PLANNER_MODEL") or base
    worker = args.worker_model or os.environ.get("LASR_WORKER_MODEL") or base
    return planner, worker


def main() -> None:
    parser = argparse.ArgumentParser(prog="lasr", description="LASR runtime prototype")
    parser.add_argument("--version", action="version", version=f"LASR {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run an offline architecture demonstration")
    demo.add_argument("--db", default="lasr-demo.db", help="SQLite database path")
    demo.add_argument("--token-budget", type=int, default=450)

    benchmark = sub.add_parser("benchmark", help="run the offline context retrieval benchmark")
    benchmark.add_argument("--token-budget", type=int, default=350)

    replay = sub.add_parser("replay", help="replay a saved context selection record")
    replay.add_argument("record", help="path to a context replay JSON record")

    _add_hunt(sub)

    status = sub.add_parser("status", help="print live hunt status JSON")
    status.add_argument("path", nargs="?", default="lasr-status.json",
                        help="status file written by lasr hunt (team mode)")

    args = parser.parse_args()
    if args.command == "demo":
        run_demo(args.db, args.token_budget)
    elif args.command == "benchmark":
        print(benchmark_json(args.token_budget))
    elif args.command == "replay":
        plan = replay_context(args.record, ContextCompiler())
        print(f"Replay matched: {len(plan.selected)} selected, {len(plan.omitted_ids)} omitted, {plan.estimated_tokens} estimated tokens")
    elif args.command == "status":
        try:
            with open(args.path, encoding="utf-8") as handle:
                print(handle.read())
        except OSError as exc:
            print(f"lasr status: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
    elif args.command == "hunt":
        try:
            config = HuntConfig(
                goal=args.goal, target=args.target, scope=args.scope,
                identify=args.identify, max_steps=args.max_steps,
                max_llm_calls=args.max_llm_calls, max_tool_calls=args.max_tool_calls,
                timeout_seconds=args.timeout, workspace=args.workspace,
                mode=args.mode, workers=args.workers, max_rounds=args.max_rounds,
                max_tool_calls_per_intent=args.max_tool_calls_per_intent,
                max_browser_tabs=args.max_browser_tabs,
                status_path=args.status_file,
                codemode=None if args.codemode is None else args.codemode == "on",
                codemode_max_inner_calls=args.codemode_max_inner_calls)
            store = EventStore(args.db)
            try:
                if args.mode == "single":
                    provider = OpenAICompatibleProvider.from_env(
                        model=args.model, base_url=args.base_url, timeout=args.llm_timeout)
                    summary = HuntEngine(provider, store, config).run()
                else:
                    planner_model, worker_model = resolve_role_models(args)
                    planner = OpenAICompatibleProvider.from_env(
                        model=planner_model, base_url=args.base_url, timeout=args.llm_timeout)
                    worker = OpenAICompatibleProvider.from_env(
                        model=worker_model, base_url=args.base_url, timeout=args.llm_timeout)
                    summary = TeamEngine(planner, worker, store, config).run()
            finally:
                store.close()
        except ValueError as exc:
            print(f"lasr hunt: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        print(json.dumps(summary.to_dict(), indent=2))
        if summary.status == "error":
            raise SystemExit(1)


if __name__ == "__main__":
    main()
