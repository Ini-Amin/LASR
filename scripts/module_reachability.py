#!/usr/bin/env python3
"""Audit LASR module import reachability from the CLI entrypoint.

Every module under ``src/lasr`` should either be reachable from ``cli.py``
through static imports or be an explicitly classified library-only surface
(exercised directly by scripts/tests rather than the default CLI path).
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1] / "src" / "lasr"

LIBRARY_ONLY: dict[str, str] = {
    "artifact_safety": "operator artifact guard library used by protection tests",
    "authorization": "dashboard authorization and browser policy helpers",
    "capabilities": "capability registry helper used by runtime tests",
    "cross_model": "Sec-ACE cross-model evaluation helper",
    "lab": "fixture server library; local_lab wraps the CLI path",
    "p6_benchmark": "offline P6 benchmark harness module",
    "release_gate": "repository release-gate runner invoked with python -m",
    "report_export": "finalized report delivery helper used by reports/tests",
    "report_inspection": "report inspection helper used by review tooling",
    "snapshots": "workspace snapshot helpers used by dashboard/tests",
    "ttda_benchmark": "offline TTDA benchmark harness module",
    "waf_reconcile": "WAF reconciliation helper used by offline benchmark tests",
}


def _module_paths(root: Path) -> dict[str, Path]:
    return {
        path.stem: path for path in sorted(root.glob("*.py"))
        if path.stem not in {"__init__", "__main__"}
    }


def _imports(path: Path, known: set[str]) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return set()
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in known:
                    found.add(top)
                elif alias.name.startswith("lasr."):
                    target = alias.name.split(".")[1]
                    if target in known:
                        found.add(target)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.module:
                top = node.module.split(".")[0]
                if top in known:
                    found.add(top)
            elif node.level and not node.module:
                for alias in node.names:
                    if alias.name in known:
                        found.add(alias.name)
            elif node.module:
                if node.module.split(".")[0] == "lasr":
                    parts = node.module.split(".")
                    if len(parts) > 1 and parts[1] in known:
                        found.add(parts[1])
                    for alias in node.names:
                        if alias.name in known:
                            found.add(alias.name)
                for alias in node.names:
                    if alias.name in known and node.module in {"lasr", ""}:
                        found.add(alias.name)
    return found


def reachable_from(root: Path, entry: str = "cli") -> tuple[list[str], dict[str, list[str]]]:
    modules = _module_paths(root)
    known = set(modules)
    graph = {
        name: _imports(path, known)
        for name, path in modules.items()
        if name != entry
    }
    if entry not in modules:
        return [], graph
    seen = {entry}
    stack = [entry]
    while stack:
        current = stack.pop()
        deps = _imports(modules[current], known) if current in modules else set()
        graph[current] = deps
        for dep in deps:
            if dep not in seen:
                seen.add(dep)
                stack.append(dep)
    return sorted(seen), graph


def audit(root: Path = ROOT, entry: str = "cli") -> dict[str, Any]:
    reachable, graph = reachable_from(root, entry=entry)
    modules = sorted(_module_paths(root))
    reachable_set = set(reachable)
    unreachable = sorted(name for name in modules if name not in reachable_set)
    unclassified = sorted(
        name for name in unreachable if name not in LIBRARY_ONLY)
    stale = sorted(name for name in LIBRARY_ONLY if name not in unreachable)
    return {
        "root": str(root),
        "entry": entry,
        "module_count": len(modules),
        "reachable": reachable,
        "unreachable": unreachable,
        "library_only": {name: LIBRARY_ONLY[name] for name in unreachable
                         if name in LIBRARY_ONLY},
        "unclassified": unclassified,
        "stale_classifications": stale,
        "import_graph": {name: sorted(graph.get(name, set()))
                         for name in modules},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT),
                        help="directory containing LASR modules")
    parser.add_argument("--entry", default="cli", help="entrypoint module stem")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--strict", action="store_true",
                        help="exit nonzero on unclassified unreachable modules")
    args = parser.parse_args(argv)
    result = audit(Path(args.root), entry=args.entry)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"modules: {result['module_count']}")
        print(f"reachable from {result['entry']}: {len(result['reachable'])}")
        print(f"library-only: {len(result['unreachable'])}")
        for name in result["unreachable"]:
            reason = result["library_only"].get(name, "UNCLASSIFIED")
            print(f"  {name}: {reason}")
        if result["stale_classifications"]:
            print("stale classifications: " + ", ".join(
                result["stale_classifications"]))
        if result["unclassified"]:
            print("unclassified: " + ", ".join(result["unclassified"]))
    if args.strict and result["unclassified"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
