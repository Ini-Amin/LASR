#!/usr/bin/env python3
"""Build or check the deterministic typed pack-relation sidecar.

This script reads checksummed JSON and manifest metadata only.  It never edits
pack sources and never evaluates or runs commands found in pack documents.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from lasr.pack_graph import (  # noqa: E402
    DEFAULT_PACK_RELATIONS_PATH,
    PACK_RELATIONS_SCHEMA_VERSION,
    artex_record_id,
    plumb_expert_id,
    pojun_entry_id,
)
from lasr.packs import MAX_READ_CHARS, PackError, PackLibrary  # noqa: E402

# These joins are intentionally small and reviewed.  They are not inferred from
# lexical similarity or from executable/tool claims in third-party documents.
_EXPERT_PLAYBOOKS = {
    "vuln_authz_horizontal": (
        "plumb/playbooks/idor-bola-state-matrix.md",
        ("horizontal",),
        "The Pojun/Plumb object-role checks and this playbook both use cross-user object state matrices.",
    ),
    "vuln_ssrf": (
        "plumb/playbooks/ssrf-cloud-metadata.md",
        ("ssrf",),
        "The SSRF expert explicitly requires callback evidence and the playbook covers its cloud-metadata case.",
    ),
    "vuln_sqli": (
        "plumb/playbooks/sqli-orm-quick.md",
        ("sqli",),
        "The SQL injection expert and ORM playbook address the same parameterized-query verification boundary.",
    ),
    "vuln_xxe_xml": (
        "plumb/playbooks/xxe-deserialization.md",
        ("xxe",),
        "The XML external-entity expert and XXE playbook share parser and resolver verification checks.",
    ),
}
_EXPERT_TAXONOMIES = {
    "vuln_authz_horizontal": ("artex.cwe.CWE-862", "artex.wstg.WSTG-ATHZ-01"),
    "vuln_authz_vertical": ("artex.cwe.CWE-862", "artex.wstg.WSTG-ATHZ-01"),
    "vuln_admin_surface": ("artex.cwe.CWE-862", "artex.wstg.WSTG-ATHZ-01"),
    "vuln_business_logic": ("artex.wstg.WSTG-BUSL-01",),
    "vuln_deserialization": ("artex.cwe.CWE-502",),
    "vuln_sqli": ("artex.cwe.CWE-89", "artex.wstg.WSTG-INPV-01"),
    "vuln_ssrf": ("artex.cwe.CWE-918",),
    "vuln_xxe_xml": ("artex.cwe.CWE-611", "artex.wstg.WSTG-INPV-01"),
}


def _entry_id(domain: str, title: str) -> str:
    return pojun_entry_id(domain, title)


# Optional catalog navigation/reference links.  ``optional`` means the other
# catalog need not be installed in a reduced distribution, not that a missing
# target may be silently omitted from expansion diagnostics.
_CURATED_REFERENCES = (
    {
        "source": _entry_id("kb-web-api", "Object-level authorization and mass assignment"),
        "target": "plumb.expert.vuln_authz_horizontal",
        "rationale": "The actual entry tags authorization/idor and checks cross-user object identifiers.",
    },
    {
        "source": _entry_id("kb-web-api", "GraphQL and batch endpoint abuse"),
        "target": "plumb/playbooks/graphql-depth-authz.md",
        "rationale": "Both source objects cover GraphQL resolver authorization, aliases, depth, and batching.",
    },
    {
        "source": _entry_id("kb-web-api", "GraphQL and batch endpoint abuse"),
        "target": "claude-bug-bounty/skills/graphql-audit/SKILL.md",
        "rationale": "The installed CBB GraphQL reference covers resolver authorization and alias/array batching.",
    },
    {
        "source": _entry_id("kb-web-api", "GraphQL and batch endpoint abuse"),
        "target": "claude-red/Skills/web/offensive-graphql/SKILL.md",
        "rationale": "The installed C-RED GraphQL reference covers nested authorization and batch amplification.",
    },
    {
        "source": _entry_id("kb-supply-chain", "Dependency confusion and registry scope"),
        "target": "claude-red/Skills/supply-chain/offensive-dependency-confusion/SKILL.md",
        "rationale": "Both installed records specifically address dependency confusion and namespace ownership.",
    },
    {
        "source": "claude-bug-bounty/SKILL.md",
        "target": "claude-bug-bounty/skills/bb-methodology/SKILL.md",
        "rationale": "CBB SKILL.md line 53 explicitly names this local methodology document.",
    },
    {
        "source": "claude-bug-bounty/OPENCODE.md",
        "target": "claude-bug-bounty/skills/bb-methodology/SKILL.md",
        "rationale": "CBB OPENCODE.md lists bb-methodology as its workflow and tool-routing skill.",
    },
    {
        "source": "claude-red/MINDMAP.md",
        "target": "claude-red/Skills/web/offensive-idor/SKILL.md",
        "rationale": "C-RED MINDMAP.md maps Authorization to web/offensive-idor.",
    },
    {
        "source": "claude-red/MINDMAP.md",
        "target": "claude-red/Skills/web/offensive-graphql/SKILL.md",
        "rationale": "C-RED MINDMAP.md maps API testing to web/offensive-graphql.",
    },
)


def _load_json(library: PackLibrary, item_id: str) -> tuple[Any, str]:
    item = library.get_item(item_id)
    response = library.read(item_id, max_chars=MAX_READ_CHARS)
    if response["truncated"]:
        raise PackError(f"JSON source exceeds verified read bound: {item_id}")
    try:
        return json.loads(response["content"]), item.sha256
    except ValueError as exc:
        raise PackError(f"invalid JSON source {item_id}: {exc}") from exc


def _source(library: PackLibrary, item_id: str, **extra: Any) -> dict[str, Any]:
    return {"item_id": item_id, "sha256": library.get_item(item_id).sha256, **extra}


def build_relations(library: PackLibrary) -> dict[str, Any]:
    """Derive typed identities from current sources and add reviewed relations."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    omitted: list[dict[str, str]] = []

    def dependency(source: str, target: str, rationale: str) -> None:
        # Required targets are always validated against this exact library.
        library.get_item(target)
        edges.append({
            "source": source,
            "target": target,
            "kind": "depends_on",
            "optional": False,
            "rationale": rationale,
        })

    def reference(
        source: str,
        target: str,
        rationale: str,
        *,
        context: list[str] | tuple[str, ...] = (),
    ) -> None:
        try:
            for endpoint in (source, target):
                if endpoint.startswith(("plumb.expert.", "pojun.", "artex.")):
                    if not any(node["id"] == endpoint for node in nodes):
                        raise PackError(f"typed relation endpoint is not installed: {endpoint}")
                else:
                    library.get_item(endpoint)
        except PackError:
            omitted.append({"source": source, "target": target, "reason": "target_or_source_not_installed"})
            return
        edges.append({
            "source": source,
            "target": target,
            "kind": "references",
            "optional": True,
            "context": list(context),
            "rationale": rationale,
        })

    pojun_root = "pojun/kb-packs"
    pojun_paths = sorted(
        item.id for item in library.items(pack="pojun")
        if item.id.startswith(pojun_root + "/") and item.id.endswith("/entries.json")
    )
    if len(pojun_paths) != 11:
        raise PackError(f"expected 11 Pojun domain files, found {len(pojun_paths)}")
    for source_item_id in pojun_paths:
        domain = source_item_id.split("/")[-2]
        data, _ = _load_json(library, source_item_id)
        if not isinstance(data, list) or len(data) != 3:
            raise PackError(f"expected exactly three Pojun entries in {source_item_id}")
        ids = [_entry_id(domain, entry["title"]) for entry in data]
        for index, entry in enumerate(data):
            if set(entry) != {"title", "description", "detail", "checks", "tags"}:
                raise PackError(f"unexpected Pojun fields in {source_item_id}[{index}]")
            node_id = ids[index]
            nodes.append({
                "id": node_id,
                "kind": "pojun.entry",
                "domain": domain,
                "source": _source(library, source_item_id, index=index),
            })
            dependency(node_id, source_item_id, "The typed object is an exact index into this immutable JSON array.")
            for neighbor_index in (index - 1, index + 1):
                if 0 <= neighbor_index < len(ids):
                    edges.append({
                        "source": node_id,
                        "target": ids[neighbor_index],
                        "kind": "neighbor",
                        "optional": False,
                        "rationale": "Adjacent authored entry in the same original domain array.",
                    })

    roster_id = "plumb/experts/roster.json"
    roster, _ = _load_json(library, roster_id)
    experts = roster.get("experts") if isinstance(roster, dict) else None
    if not isinstance(experts, dict) or not experts:
        raise PackError("Plumb roster has no experts object")
    for expert, roster_entry in sorted(experts.items()):
        if set(roster_entry) != {"title", "purpose"}:
            raise PackError(f"unexpected Plumb roster fields for {expert}")
        node_id = plumb_expert_id(expert)
        nodes.append({
            "id": node_id,
            "kind": "plumb.expert",
            "domain": "offensive-audit",
            "source": _source(library, roster_id, key=expert),
        })
        dependency(node_id, roster_id, "Title and purpose come only from this roster key.")
        dependency(
            node_id,
            f"plumb/experts/{expert}/AGENTS.md",
            "Required original specialist note paired with this roster key.",
        )
        dependency(
            node_id,
            f"plumb/experts/{expert}/checks.md",
            "Required original verification checklist paired with this roster key.",
        )

    for taxonomy, item_id in (
        ("cwe", "artex/data/cwe.json"),
        ("attack", "artex/data/attack.json"),
        ("wstg", "artex/data/wstg.json"),
    ):
        data, _ = _load_json(library, item_id)
        records = data.get("items") if isinstance(data, dict) else None
        if not isinstance(records, list):
            raise PackError(f"invalid ARTEX quick map: {item_id}")
        for index, record in enumerate(records):
            if not isinstance(record, dict) or not isinstance(record.get("id"), str):
                raise PackError(f"invalid ARTEX record at {item_id}[{index}]")
            external_id = record["id"]
            node_id = artex_record_id(taxonomy, external_id)
            domain = "mitre-attack" if taxonomy == "attack" else taxonomy
            nodes.append({
                "id": node_id,
                "kind": "artex.record",
                "domain": domain,
                "taxonomy": taxonomy,
                "external_id": external_id,
                "source": _source(library, item_id, index=index),
            })
            dependency(node_id, item_id, "The exact quick-map record; this is not a complete upstream taxonomy.")

    for expert, (playbook_id, context, rationale) in _EXPERT_PLAYBOOKS.items():
        if expert not in experts:
            raise PackError(f"curated Plumb playbook references unknown expert {expert}")
        reference(plumb_expert_id(expert), playbook_id, rationale, context=context)
    for expert, targets in _EXPERT_TAXONOMIES.items():
        if expert not in experts:
            raise PackError(f"curated ARTEX edge references unknown expert {expert}")
        for target in targets:
            reference(
                plumb_expert_id(expert),
                target,
                "Reviewed vulnerability-class mapping to an exact installed quick-map record.",
            )
    for raw in _CURATED_REFERENCES:
        reference(raw["source"], raw["target"], raw["rationale"])

    nodes.sort(key=lambda node: node["id"])
    edges.sort(key=lambda edge: (edge["source"], edge["kind"], edge["target"]))
    return {
        "schema_version": PACK_RELATIONS_SCHEMA_VERSION,
        "generator": "scripts/build_pack_graph.py",
        "semantics": {
            "source_content": "Exact objects are read from checksummed original files at run time.",
            "references": "Reviewed navigation only; optional means a reduced catalog may omit the target.",
            "dependencies": "Required for a typed representation and never hidden by reference filters.",
            "neighbors": "Adjacent original Pojun array entries; excluded from default graph expansion.",
            "pojun_id": "pojun.<canonical-domain>.<ascii-slug>-<sha256(domain NUL title)[:12]>",
            "coverage": "33 Pojun entries, 51 Plumb experts, and 34 ARTEX quick-map records; no full-taxonomy claim.",
            "execution": "Read-only. No redcat/Decepticon execution and no upstream command or arbitrary script execution.",
        },
        "omitted_optional_references": sorted(
            omitted, key=lambda value: (value["source"], value["target"])
        ),
        "nodes": nodes,
        "edges": edges,
    }


def serialize_relations(relations: dict[str, Any]) -> str:
    return json.dumps(relations, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, help="packs root (defaults to bundled data/packs)")
    parser.add_argument("--output", type=Path, default=DEFAULT_PACK_RELATIONS_PATH)
    parser.add_argument("--check", action="store_true", help="compare without writing")
    args = parser.parse_args(argv)
    library = PackLibrary.load(args.root)
    relations = build_relations(library)
    serialized = serialize_relations(relations)
    if args.check:
        try:
            current = args.output.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"pack relations missing: {exc}", file=sys.stderr)
            return 1
        if current != serialized:
            print(f"pack relations stale: {args.output}; run scripts/build_pack_graph.py", file=sys.stderr)
            return 1
        print(json.dumps({
            "ok": True,
            "check": True,
            "typed_nodes": len(relations["nodes"]),
            "edges": len(relations["edges"]),
            "omitted_optional_references": len(relations["omitted_optional_references"]),
        }, sort_keys=True))
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_name(args.output.name + ".tmp")
    temporary.write_text(serialized, encoding="utf-8")
    temporary.replace(args.output)
    print(json.dumps({
        "ok": True,
        "output": str(args.output),
        "typed_nodes": len(relations["nodes"]),
        "edges": len(relations["edges"]),
        "omitted_optional_references": len(relations["omitted_optional_references"]),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
