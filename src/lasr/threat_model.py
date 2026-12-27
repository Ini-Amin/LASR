"""Deterministic STRIDE threat model and test-object registry from run events.

This module is a read-only projection over the event ledger (plus an optional
operator-supplied object list). It never contacts the network, executes content,
or prompts an LLM. Every output is sorted and bounded so the same ledger yields
the same report.
"""
from __future__ import annotations

from typing import Any

from .coverage import TEST_CLASSES, analyze_hunt, parse_tool_assets
from .frontier import build_frontier
from .store import select_run_id
from .taxonomy import classify_test_class

SCHEMA_VERSION = 1
STRIDE_BY_CLASS: dict[str, str] = {
    "recon": "Information Disclosure",
    "info_disclosure": "Information Disclosure",
    "auth": "Spoofing",
    "access_control": "Elevation of Privilege",
    "injection": "Tampering",
    "xss": "Tampering",
    "ssrf": "Tampering",
    "misconfig": "Tampering",
    "business_logic": "Repudiation",
    "other": "Denial of Service",
}
CLASS_PRIORITY = {
    "auth": 0, "access_control": 0, "injection": 1, "xss": 1, "ssrf": 1,
    "misconfig": 2, "info_disclosure": 2, "business_logic": 3,
    "recon": 4, "other": 5,
}
STATUS_RANK = {"untested": 0, "tested": 1, "blocked": 2, "finding": 3}
OBJECT_KINDS = frozenset({"endpoint", "account", "identity", "file", "other"})


def _in_run(event: Any, run_id: str) -> bool:
    payload = getattr(event, "payload", None) or {}
    if not isinstance(payload, dict):
        return False
    return bool(run_id) and str(payload.get("run_id") or "") == run_id


def _normalize_objects(objects: Any) -> list[dict[str, Any]]:
    if objects is None:
        return []
    if isinstance(objects, dict) and isinstance(objects.get("test_objects"), list):
        objects = objects["test_objects"]
    if not isinstance(objects, (list, tuple)):
        raise ValueError("objects must be a list or an object with test_objects")
    result: list[dict[str, Any]] = []
    for item in objects:
        if not isinstance(item, dict):
            raise ValueError("each test object must be a JSON object")
        object_id = str(item.get("id") or "").strip()
        if not object_id:
            raise ValueError("test object id is required")
        kind = str(item.get("kind") or "other").strip().lower()
        if kind not in OBJECT_KINDS:
            raise ValueError(f"unknown test object kind {kind!r}")
        result.append({
            "id": object_id,
            "kind": kind,
            "label": str(item.get("label") or object_id)[:200],
            "provenance": ["agent_reported"],
            "tested_classes": [
                str(c) for c in (item.get("tested_classes") or [])
                if str(c) in TEST_CLASSES],
            "finding_count": 0,
            "params": [str(p) for p in (item.get("params") or [])][:50],
            "identities": [str(i) for i in (item.get("identities") or [])][:20],
            "status": str(item.get("status") or "untested"),
        })
    return result


def build_threat_model(store: Any = None, run_id: str | None = None, *,
                       events: list[Any] | None = None,
                       objects: Any = None,
                       max_items: int = 200) -> dict[str, Any]:
    """Build a bounded threat model and test-object registry from events."""
    if events is None:
        if store is None:
            raise ValueError("build_threat_model requires a store or events")
        events = store.list_events(limit=1_000_000)
    selected = select_run_id(events, run_id)
    run_events = [e for e in events if _in_run(e, selected)]
    analysis = analyze_hunt(store, selected or None, events=events)
    frontier = build_frontier(store=store, run_id=selected or None, events=events)
    operator_objects = _normalize_objects(objects)
    limit = max(1, int(max_items))

    scope: list[str] = []
    for event in run_events:
        etype = str(getattr(event, "event_type", ""))
        if etype in {"hunt.started", "harness.run_created"}:
            payload = getattr(event, "payload", None) or {}
            raw_scope = payload.get("scope") or []
            if isinstance(raw_scope, (list, tuple)):
                candidates = [str(item) for item in raw_scope if str(item).strip()]
                if candidates:
                    scope = sorted(set(candidates))
                    break

    params_by_endpoint: dict[str, list[str]] = {}
    for node in analysis.asset_graph.nodes_of_type("parameter"):
        attrs = node.get("attributes") or {}
        endpoint = str(attrs.get("endpoint") or "")
        name = str(attrs.get("name") or "")
        if endpoint and name and name not in params_by_endpoint.get(endpoint, []):
            params_by_endpoint.setdefault(endpoint, []).append(name)

    identities_by_endpoint: dict[str, set[str]] = {}
    for event in run_events:
        if str(getattr(event, "event_type", "")) != "hunt.tool_call":
            continue
        payload = getattr(event, "payload", None) or {}
        arguments = payload.get("arguments") or {}
        identity = str(arguments.get("identity") or "").strip()
        if not identity:
            continue
        for spec in parse_tool_assets(str(payload.get("tool") or ""), arguments):
            if spec.get("kind") == "endpoint":
                row = f"{spec['method'].upper()} {spec['host']}{spec['path']}"
                identities_by_endpoint.setdefault(row, set()).add(identity)

    matrix = analysis.matrix
    threats: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    test_objects: dict[str, dict[str, Any]] = {}

    for row in sorted(matrix.rows):
        params = sorted(params_by_endpoint.get(row, []))
        for column in TEST_CLASSES:
            cell = matrix.cells[row][column]
            status = cell["status"]
            if status == "untested":
                if params and column in {"access_control", "injection", "xss"}:
                    threats.append({
                        "asset": row, "test_class": column, "status": "untested",
                        "stride": STRIDE_BY_CLASS[column],
                        "params": params,
                        "provenance": list(cell.get("provenance") or []),
                        "intents": list(cell.get("intents") or []),
                        "findings": list(cell.get("findings") or []),
                    })
                gaps.append({"asset": row, "class": column, "status": status})
                continue
            taxonomy = classify_test_class(column)
            threats.append({
                "asset": row, "test_class": column, "status": status,
                "stride": STRIDE_BY_CLASS[column],
                "owasp": [item["id"] for item in taxonomy["owasp"]],
                "cwe": [item["id"] for item in taxonomy["cwe"]],
                "wstg": list(taxonomy["wstg"]),
                "params": params,
                "provenance": list(cell.get("provenance") or []),
                "intents": list(cell.get("intents") or []),
                "findings": list(cell.get("findings") or []),
            })
        statuses = [matrix.cells[row][column]["status"] for column in TEST_CLASSES]
        test_objects[row] = {
            "id": row,
            "kind": "file" if row.startswith("FILE ") else "endpoint",
            "label": row,
            "params": params,
            "identities": sorted(identities_by_endpoint.get(row, set())),
            "tested_classes": [
                column for column in TEST_CLASSES
                if matrix.cells[row][column]["status"] in {"tested", "finding"}],
            "finding_count": sum(
                len(matrix.cells[row][column]["findings"])
                for column in TEST_CLASSES),
            "status": ("finding" if "finding" in statuses else
                       "blocked" if all(s == "blocked" for s in statuses) else
                       "tested" if "tested" in statuses else "untested"),
            "provenance": sorted({
                provenance for column in TEST_CLASSES
                for provenance in matrix.cells[row][column].get("provenance", [])
            } or {"machine_observed"}),
        }

    for identity in frontier.get("identities") or []:
        key = f"identity:{identity}"
        test_objects.setdefault(key, {
            "id": key, "kind": "identity", "label": identity,
            "params": [], "identities": [str(identity)],
            "tested_classes": [], "finding_count": 0, "status": "untested",
            "provenance": ["machine_observed"],
        })

    for item in operator_objects:
        key = item["id"]
        existing = test_objects.get(key)
        if existing is not None:
            for provenance in item["provenance"]:
                if provenance not in existing["provenance"]:
                    existing["provenance"].append(provenance)
            for name in item["tested_classes"]:
                if name not in existing["tested_classes"]:
                    existing["tested_classes"].append(name)
            for identity in item["identities"]:
                if identity not in existing["identities"]:
                    existing["identities"].append(identity)
            existing["status"] = item["status"] if existing["status"] == "untested" \
                else existing["status"]
        else:
            test_objects[key] = item

    threats.sort(key=lambda d: (
        -STATUS_RANK.get(d["status"], 0),
        CLASS_PRIORITY.get(d["test_class"], 9),
        d["asset"], d["test_class"]))
    gaps.sort(key=lambda d: (
        CLASS_PRIORITY.get(d["class"], 9),
        0 if d["status"] == "blocked" else 1,
        d["asset"], d["class"]))
    for index, item in enumerate(threats[:limit], 1):
        item["id"] = f"TM-{index:04d}"
    ordered_objects = [test_objects[key] for key in sorted(test_objects)][:limit]
    bounded_gaps = gaps[:limit]
    counts = {
        "events": len(run_events),
        "threats": min(len(threats), limit),
        "test_objects": len(ordered_objects),
        "gaps": len(bounded_gaps),
        "operator_objects": len(operator_objects),
        "finding_cells": sum(
            1 for row in matrix.rows for column in TEST_CLASSES
            if matrix.cells[row][column]["status"] == "finding"),
        "stride": {
            name: sum(1 for item in threats[:limit] if item["stride"] == name)
            for name in sorted({item["stride"] for item in threats[:limit]})},
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": selected,
        "scope": scope,
        "counts": counts,
        "threats": threats[:limit],
        "test_objects": ordered_objects,
        "gaps": bounded_gaps,
        "sources": {
            "events": len(run_events),
            "operator_objects": len(operator_objects),
        },
    }


def render_threat_model(report: dict[str, Any]) -> str:
    """Render a compact text summary of a threat-model report."""
    counts = report.get("counts") or {}
    lines = [
        f"Run: {report.get('run_id') or '(none)'}",
        f"Scope: {', '.join(report.get('scope') or []) or '(none)'}",
        f"Events: {counts.get('events', 0)}  "
        f"Threats: {counts.get('threats', 0)}  "
        f"Test objects: {counts.get('test_objects', 0)}  "
        f"Gaps: {counts.get('gaps', 0)}",
    ]
    stride = counts.get("stride") or {}
    if stride:
        lines.append("STRIDE: " + ", ".join(
            f"{name}={count}" for name, count in sorted(stride.items())))
    lines.append("Threats (top):")
    for item in (report.get("threats") or [])[:10]:
        lines.append(
            f"  {item['id']} [{item['status']}] {item['stride']}: "
            f"{item['test_class']} on {item['asset']}")
    lines.append("Test objects:")
    for item in (report.get("test_objects") or [])[:10]:
        lines.append(
            f"  {item['kind']:8} {item['status']:8} {item['label'][:90]} "
            f"({'agent_reported' if 'agent_reported' in item['provenance'] else 'machine_observed'})")
    return "\n".join(lines)
