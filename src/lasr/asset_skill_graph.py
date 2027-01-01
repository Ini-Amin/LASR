"""Lightweight asset -> skill graph on SQLite (no external graph database).

An asset (host, endpoint, signal/artifact, api surface) is classified by
deterministic rules into skills that must be checked next, then one hop of
static skill->skill pivot edges expands the frontier. Rows are stored in a
small rebuildable SQLite database so repeated hunts accumulate edges.

No network I/O and no secrets: only asset identifiers and skill ids.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable, Mapping

_RULES_FILE = Path(__file__).with_name("data") / "asset_skill_rules.json"
_CACHE: dict[str, Any] = {"mtime": None, "data": None}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    attrs TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    UNIQUE(run_id, kind, value)
);
CREATE TABLE IF NOT EXISTS edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    src_kind TEXT NOT NULL,
    src_value TEXT NOT NULL,
    dst_kind TEXT NOT NULL,
    dst_value TEXT NOT NULL,
    relation TEXT NOT NULL DEFAULT 'requires_check',
    weight REAL NOT NULL DEFAULT 1.0,
    rule_id TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    UNIQUE(run_id, src_kind, src_value, dst_kind, dst_value, relation, rule_id)
);
CREATE INDEX IF NOT EXISTS idx_edges_run_src ON edges(run_id, src_kind, src_value);
CREATE INDEX IF NOT EXISTS idx_edges_run_dst ON edges(run_id, dst_kind, dst_value);
"""


def load_rules(path: str | Path | None = None) -> dict[str, Any]:
    """Load and cache the asset->skill rule table. Never raises."""
    target = Path(path) if path else _RULES_FILE
    try:
        mtime = target.stat().st_mtime
    except OSError:
        return {"rules": [], "skill_edges": []}
    if _CACHE["mtime"] == mtime and _CACHE["data"] is not None:
        return _CACHE["data"]
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"rules": [], "skill_edges": []}
    rules = [r for r in raw.get("rules") or () if isinstance(r, dict)]
    edges = [e for e in raw.get("skill_edges") or () if isinstance(e, dict)]
    compiled: list[dict[str, Any]] = []
    for rule in rules:
        patterns: list[re.Pattern[str]] = []
        for pat in rule.get("any") or ():
            try:
                patterns.append(re.compile(str(pat), re.I))
            except re.error:
                continue
        compiled.append({
            "id": str(rule.get("id") or ""),
            "kind": str(rule.get("kind") or "endpoint").lower(),
            "patterns": patterns,
            "skills": [str(s) for s in (rule.get("skills") or ()) if s],
            "relation": str(rule.get("relation") or "requires_check"),
        })
    data = {"rules": compiled, "skill_edges": edges}
    _CACHE["mtime"] = mtime
    _CACHE["data"] = data
    return data


def _text_of(kind: str, value: str, attrs: Mapping[str, Any] | None = None) -> str:
    parts = [str(value or "")]
    if attrs:
        try:
            parts.append(json.dumps(attrs, sort_keys=True, default=str))
        except (TypeError, ValueError):
            parts.append(str(attrs))
    return "\n".join(parts)


def classify(kind: str, value: str, attrs: Mapping[str, Any] | None = None
             ) -> list[dict[str, Any]]:
    """Return matching rules for an asset: ``[{"id", "skills", "relation"}]``."""
    rules = load_rules()["rules"]
    kind_l = str(kind or "endpoint").strip().lower()
    text = _text_of(kind_l, value, attrs)
    hits: list[dict[str, Any]] = []
    for rule in rules:
        if rule["kind"] not in (kind_l, "asset"):
            continue
        if any(p.search(text) for p in rule["patterns"]):
            hits.append({"id": rule["id"], "skills": rule["skills"],
                         "relation": rule["relation"]})
    return hits


def skill_pivots(skill: str) -> list[dict[str, Any]]:
    """One-hop pivot skills from static skill->skill edges."""
    out: list[dict[str, Any]] = []
    for edge in load_rules()["skill_edges"]:
        if str(edge.get("src") or "") != skill:
            continue
        out.append({
            "skill": str(edge.get("dst") or ""),
            "relation": str(edge.get("relation") or "pivot"),
            "weight": float(edge.get("weight") or 0.5),
            "via": skill,
        })
    return out


def suggest_skills(kind: str, value: str,
                   attrs: Mapping[str, Any] | None = None, *,
                   include_pivots: bool = True,
                   max_skills: int = 12) -> dict[str, Any]:
    """Pure classification + pivot expansion (no database writes)."""
    hits = classify(kind, value, attrs)
    direct: dict[str, dict[str, Any]] = {}
    for hit in hits:
        for skill in hit["skills"]:
            entry = direct.setdefault(skill, {
                "skill": skill, "weight": 1.0, "relation": hit["relation"],
                "hops": 0, "path": [skill], "rules": []})
            entry["rules"].append(hit["id"])
    pivots: dict[str, dict[str, Any]] = {}
    if include_pivots:
        for skill in list(direct):
            for pivot in skill_pivots(skill):
                if pivot["skill"] in direct or not pivot["skill"]:
                    continue
                existing = pivots.get(pivot["skill"])
                if existing is None or pivot["weight"] > existing["weight"]:
                    pivots[pivot["skill"]] = {
                        "skill": pivot["skill"], "weight": pivot["weight"],
                        "relation": pivot["relation"], "hops": 1,
                        "path": [skill, pivot["skill"]], "via": skill}
    ranked = sorted(
        list(direct.values()) + list(pivots.values()),
        key=lambda e: (-e["weight"], e["hops"], e["skill"]))[:max(1, max_skills)]
    return {
        "kind": str(kind or "").lower(),
        "value": str(value or ""),
        "rules": [h["id"] for h in hits],
        "skills": ranked,
    }


class AssetSkillGraph:
    """SQLite-backed asset/skill graph scoped per run id."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "AssetSkillGraph":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def record_asset(self, run_id: str, kind: str, value: str,
                     attrs: Mapping[str, Any] | None = None) -> int:
        material = ""
        if attrs:
            try:
                material = json.dumps(dict(attrs), sort_keys=True, default=str)
            except (TypeError, ValueError):
                material = str(attrs)
        cur = self._conn.execute(
            "INSERT INTO assets(run_id, kind, value, attrs, created_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(run_id, kind, value) DO UPDATE SET "
            "attrs=excluded.attrs",
            (str(run_id), str(kind).lower(), str(value), material, time.time()))
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def record_edge(self, run_id: str, src_kind: str, src_value: str,
                    dst_kind: str, dst_value: str, *,
                    relation: str = "requires_check", weight: float = 1.0,
                    rule_id: str = "", note: str = "") -> None:
        self._conn.execute(
            "INSERT OR IGNORE INTO edges(run_id, src_kind, src_value, dst_kind,"
            " dst_value, relation, weight, rule_id, note, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (str(run_id), str(src_kind).lower(), str(src_value),
             str(dst_kind).lower(), str(dst_value), relation, float(weight),
             rule_id, note, time.time()))
        self._conn.commit()

    def suggest(self, run_id: str, kind: str, value: str,
                attrs: Mapping[str, Any] | None = None, *,
                include_pivots: bool = True, max_skills: int = 12,
                record: bool = True) -> dict[str, Any]:
        """Classify an asset, persist its edges, and return ranked skills."""
        result = suggest_skills(kind, value, attrs,
                                include_pivots=include_pivots,
                                max_skills=max_skills)
        if record and run_id:
            self.record_asset(run_id, kind, value, attrs)
            for item in result["skills"]:
                if item["hops"] == 0:
                    for rule_id in item.get("rules") or [""]:
                        self.record_edge(
                            run_id, kind, value, "skill", item["skill"],
                            relation=item["relation"], weight=item["weight"],
                            rule_id=rule_id)
                else:
                    self.record_edge(
                        run_id, "skill", item.get("via") or "",
                        "skill", item["skill"], relation=item["relation"],
                        weight=item["weight"], rule_id="pivot")
        return result

    def search(self, run_id: str, value_contains: str = "", *,
               kind: str = "", limit: int = 50) -> dict[str, Any]:
        """List assets and outgoing edges for a run (substring filter)."""
        like = f"%{value_contains}%" if value_contains else "%"
        rows = self._conn.execute(
            "SELECT kind, value, attrs FROM assets WHERE run_id=? "
            "AND value LIKE ? AND (?='' OR kind=?) ORDER BY id DESC LIMIT ?",
            (str(run_id), like, kind.lower(), kind.lower(), limit)).fetchall()
        assets = []
        for row in rows:
            edges = self._conn.execute(
                "SELECT dst_kind, dst_value, relation, weight, rule_id "
                "FROM edges WHERE run_id=? AND src_kind=? AND src_value=? "
                "ORDER BY weight DESC", (str(run_id), row["kind"],
                                         row["value"])).fetchall()
            assets.append({
                "kind": row["kind"], "value": row["value"],
                "edges": [dict(e) for e in edges]})
        return {"run_id": str(run_id), "assets": assets}

    def stats(self, run_id: str = "") -> dict[str, Any]:
        if run_id:
            assets = self._conn.execute(
                "SELECT COUNT(*) FROM assets WHERE run_id=?",
                (str(run_id),)).fetchone()[0]
            edges = self._conn.execute(
                "SELECT COUNT(*) FROM edges WHERE run_id=?",
                (str(run_id),)).fetchone()[0]
        else:
            assets = self._conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
            edges = self._conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
        return {"path": self.path, "assets": int(assets), "edges": int(edges)}


def suggest_for_url(url: str, *, signals: Iterable[str] | None = None
                    ) -> dict[str, Any]:
    """Convenience: classify a URL as endpoint (+ signals) for observation hints."""
    result = suggest_skills("endpoint", str(url or ""))
    extra: list[dict[str, Any]] = []
    for signal in signals or ():
        sig = suggest_skills("signal", str(signal))
        extra.extend(sig["skills"])
    if extra:
        seen = {s["skill"] for s in result["skills"]}
        for item in sorted(extra, key=lambda e: (-e["weight"], e["skill"])):
            if item["skill"] not in seen:
                result["skills"].append(item)
                seen.add(item["skill"])
        result["skills"] = sorted(
            result["skills"], key=lambda e: (-e["weight"], e["hops"], e["skill"]))
    return result


def _default_graph_path() -> str:
    return str(Path.home() / ".local" / "share" / "lasr" / "asset_skill_graph.db")


def add_asset_graph_parser(sub: Any) -> None:
    """Register the ``lasr asset-graph`` subcommand parser."""
    import argparse

    ag = sub.add_parser(
        "asset-graph",
        help="asset->skill graph (SQLite): suggest skills for an asset, search edges")
    ag.add_argument("--graph", default=_default_graph_path(),
                    help="SQLite asset/skill graph path")
    ag.add_argument("--run-id", default="", help="run id scope")
    ag.add_argument("--json", action="store_true", help="emit JSON")
    actions = ag.add_subparsers(dest="asset_action", metavar="<action>")

    def _optional_json(subparser: Any) -> None:
        subparser.add_argument("--json", action="store_true",
                               default=argparse.SUPPRESS,
                               help="emit JSON (also accepted before the action)")

    for action_name in ("suggest", "search", "stats"):
        pass

    p_sug = actions.add_parser("suggest", help="classify an asset and rank skills")
    _optional_json(p_sug)
    p_sug.add_argument("--kind", default="endpoint", help="asset kind")
    p_sug.add_argument("--value", required=True, help="asset value (URL, header, signal)")
    p_sug.add_argument("--attr", action="append", default=[],
                       help="k=v asset attributes (repeatable)")
    p_sug.add_argument("--no-pivots", action="store_true",
                       help="skip one-hop skill->skill pivot expansion")
    p_sug.add_argument("--max-skills", type=int, default=12)

    p_search = actions.add_parser("search", help="search assets/edges in the graph")
    _optional_json(p_search)
    p_search.add_argument("--contains", default="")
    p_search.add_argument("--kind", default="")
    p_search.add_argument("--limit", type=int, default=50)

    actions.add_parser("stats", help="graph row counts")
    _optional_json(actions.choices["stats"])


def cmd_asset_graph(args: Any) -> None:
    """Execute ``lasr asset-graph``."""
    import argparse  # noqa: F401
    import sys

    graph = AssetSkillGraph(args.graph)
    try:
        action = getattr(args, "asset_action", None) or "stats"
        if action == "suggest":
            attrs = {}
            for item in getattr(args, "attr", []) or []:
                if "=" in item:
                    key, value = item.split("=", 1)
                    attrs[key] = value
            result = graph.suggest(
                args.run_id, args.kind, args.value, attrs,
                include_pivots=not getattr(args, "no_pivots", False),
                max_skills=getattr(args, "max_skills", 12))
        elif action == "search":
            result = graph.search(args.run_id, getattr(args, "contains", ""),
                                  kind=getattr(args, "kind", ""),
                                  limit=getattr(args, "limit", 50))
        else:
            result = graph.stats(args.run_id)
    finally:
        graph.close()
    if bool(getattr(args, "json", False)):
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    if action == "suggest":
        print(f"{result['kind']} {result['value'][:120]}")
        print("rules: " + (", ".join(result["rules"]) or "none"))
        for item in result["skills"]:
            path = " <- ".join(reversed(item["path"]))
            print(f"  {item['skill']} ({item['relation']} w={item['weight']}) {path}")
        return
    if action == "search":
        for asset in result["assets"]:
            print(f"[{asset['kind']}] {asset['value'][:140]}")
            for edge in asset["edges"]:
                print(f"   -> {edge['dst_kind']}:{edge['dst_value']} "
                      f"({edge['relation']} w={edge['weight']})")
        return
    print(json.dumps(result))
