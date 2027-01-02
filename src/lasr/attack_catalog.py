"""Structured web attack catalog retrieval.

Catalog entries come from ``src/lasr/data/attack_catalog.json`` (generated
by ``scripts/ingest_v13.py`` from real agent traces). Entries are offline
reference data: bug_class, context, tech, waf, payload, encoding, expected
signal and verification guidance. This module never sends network traffic.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CATALOG_FILE = Path(__file__).resolve().parent / "data" / "attack_catalog.json"
_CACHE: dict[str, Any] | None = None


def load_catalog(path: str | Path | None = None) -> dict[str, Any]:
    """Load and cache the catalog. Returns empty catalog when absent."""
    global _CACHE
    if path is not None:
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"schema_version": "0.1.0", "entries": [], "entry_count": 0}
    if _CACHE is None:
        if CATALOG_FILE.exists():
            try:
                _CACHE = json.loads(CATALOG_FILE.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                _CACHE = {"schema_version": "0.1.0", "entries": [], "entry_count": 0}
        else:
            _CACHE = {"schema_version": "0.1.0", "entries": [], "entry_count": 0}
    return _CACHE


def reset_cache() -> None:
    """Test helper: force reload on next query after regenerating the file."""
    global _CACHE
    _CACHE = None


def query_catalog(bug_class: str = "", keyword: str = "",
                  limit: int = 20, *, path: str | Path | None = None
                  ) -> dict[str, Any]:
    """Filter catalog by bug class and/or case-insensitive keyword."""
    catalog = load_catalog(path)
    entries = [dict(e) for e in catalog.get("entries", []) if isinstance(e, dict)]
    if bug_class and bug_class != "other":
        entries = [e for e in entries if e.get("bug_class") == bug_class]
    needle = keyword.lower().strip() if keyword else ""
    if needle:
        entries = [
            e for e in entries
            if any(needle in str(e.get(field) or "").lower()
                   for field in ("context", "tech", "payload", "expected_signal", "verify", "bug_class")
            )
        ]
    limit_n = max(1, min(int(limit or 20), 100))
    out = entries[:limit_n]
    return {
        "schema_version": "0.1.0",
        "query": {"bug_class": bug_class, "keyword": keyword, "limit": limit_n},
        "total_matches": len(entries),
        "count": len(out),
        "results": out,
    }


# ------------------------------------------------------------------ CLI
def add_attack_catalog_parser(sub: Any) -> None:
    """Register the ``lasr attack-catalog`` subcommand."""
    parser = sub.add_parser(
        "attack-catalog",
        help="query the structured web attack catalog built from agent traces")
    parser.add_argument("--class", dest="bug_class", default="",
                        help="bug class filter (e.g. ssrf, graphql, lfi, idor, mcp)")
    parser.add_argument("--query", default="",
                        help="case-insensitive text filter across context/payload/verification")
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--file", default=None,
                        help="override catalog JSON path")
    parser.add_argument("--json", action="store_true", dest="as_json")


def cmd_attack_catalog(args: Any) -> None:
    result = query_catalog(args.bug_class, args.query, args.limit, path=args.file)
    if getattr(args, "as_json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(f"{result['count']} of {result['total_matches']} matching entries")
    for entry in result["results"]:
        print(f"- [{entry.get('bug_class')}] {entry.get('context')}")
        print(f"  payload: {str(entry.get('payload') or '')[:160]}")
        print(f"  verify: {entry.get('verify')}")
