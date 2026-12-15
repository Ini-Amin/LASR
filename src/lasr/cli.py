from __future__ import annotations

import argparse

from . import __version__
from .benchmark import benchmark_json
from .context import ContextCompiler
from .demo import run_demo
from .replay import replay_context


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

    args = parser.parse_args()
    if args.command == "demo":
        run_demo(args.db, args.token_budget)
    elif args.command == "benchmark":
        print(benchmark_json(args.token_budget))
    elif args.command == "replay":
        plan = replay_context(args.record, ContextCompiler())
        print(f"Replay matched: {len(plan.selected)} selected, {len(plan.omitted_ids)} omitted, {plan.estimated_tokens} estimated tokens")


if __name__ == "__main__":
    main()
