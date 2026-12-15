from __future__ import annotations

import argparse

from . import __version__
from .demo import run_demo


def main() -> None:
    parser = argparse.ArgumentParser(prog="lasr", description="LASR runtime prototype")
    parser.add_argument("--version", action="version", version=f"LASR {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="run an offline architecture demonstration")
    demo.add_argument("--db", default="lasr-demo.db", help="SQLite database path")
    demo.add_argument("--token-budget", type=int, default=450)
    args = parser.parse_args()
    if args.command == "demo":
        run_demo(args.db, args.token_budget)


if __name__ == "__main__":
    main()
