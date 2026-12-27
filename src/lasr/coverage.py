"""Dual asset/exploration graphs and a coverage matrix derived from hunt events.

The asset graph models what was observed: hosts, endpoints, parameters,
files, findings, and evidence blobs. The exploration graph models how the
run explored: intents, tool usage, facts, hints, reasons, denials, loop
guards, and conclusions. Both are derived from the same append-only event
stream and linked by explicit cross-graph edges, so they can be rebuilt
from the ledger at any time.

The coverage matrix crosses discovered assets (endpoint or file rows) with
test classes (recon, auth, access control, injection, xss, ssrf, misconfig,
business logic, info disclosure, other). Each cell is untested, tested,
blocked, or finding. Nothing here contacts the network or reads target
content directly; it only projects recorded events.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

TEST_CLASSES = (
    "recon", "auth", "access_control", "injection", "xss", "ssrf",
    "misconfig", "business_logic", "info_disclosure", "other",
)

CLASS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "recon": ("recon", "enumerat", "discover", "map ", "surface", "crawl",
              "spider", "endpoint", "asset", "fingerprint", "probe", "scan"),
    "auth": ("auth", "login", "logout", "session", "token", "jwt", "oauth",
             "password", "credential", "mfa", "2fa", "signup", "register"),
    "access_control": ("access control", "access_control", "idor", "authoriz",
                       "privilege", "admin", "role", "ownership", "rbac",
                       "bola", "bfla", "permission", "tenant"),
    "injection": ("sqli", "sql injection", "injection", "command", "cmdi",
                  "nosql", "template", "ssti", "xxe", "ldap", "xpath"),
    "xss": ("xss", "cross-site", "cross site", "script", "html injection"),
    "ssrf": ("ssrf", "server-side request", "server side request", "redirect",
             "url fetch", "open redirect"),
    "misconfig": ("misconfig", "cors", "header", "tls", "default cred",
                  "debug", "exposure", "directory listing", "config"),
    "business_logic": ("business", "logic", "race", "coupon", "price",
                       "workflow", "rate limit", "payment", "refund"),
    "info_disclosure": ("disclosure", "leak", "sensitive", "stack trace",
                        "error message", "source code", "verbose"),
}

STATUS_RANK = {"untested": 0, "tested": 1, "blocked": 2, "finding": 3}
DENIED_ERRORS = {"out_of_scope", "ambiguous_url", "out_of_scope_redirect"}


def classify_text(text: str) -> list[str]:
    """Infer test classes from free text; returns ['other'] if none match."""
    lowered = str(text or "").lower()
    classes = [name for name in TEST_CLASSES if name != "other"
               and any(keyword in lowered for keyword in CLASS_KEYWORDS[name])]
    return classes or ["other"]


def classify_intent(intent: dict[str, Any]) -> list[str]:
    blob = " ".join(str(intent.get(key) or "") for key in
                    ("skill", "title", "instruction", "reason"))
    return classify_text(blob)


def endpoint_key(host: str, method: str, path: str) -> str:
    return f"{method.upper()} {host}{path}"


def normalize_path(path: str) -> str:
    path = str(path or "").strip() or "/"
    if not path.startswith("/"):
        path = "/" + path
    return path


def _split_url(url: str) -> tuple[str, str, list[tuple[str, str]]] | None:
    try:
        parsed = urlsplit(str(url or "").strip())
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.netloc.lower()
    path = normalize_path(parsed.path)
    params = [(name, "query") for name in parse_qs(parsed.query,
                                                   keep_blank_values=True)]
    return host, path, params


def _body_params(body: Any) -> list[tuple[str, str]]:
    if isinstance(body, dict):
        return [(str(key), "body") for key in body]
    if isinstance(body, str) and body.strip():
        try:
            parsed = json.loads(body)
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            return [(str(key), "body") for key in parsed]
        if "=" in body and "&" in body or re.match(r"^[^=&\s]+=[^&]*$", body):
            return [(name, "body") for name in parse_qs(body,
                                                        keep_blank_values=True)]
    return []


def _shell_urls(command: str) -> list[str]:
    return re.findall(r"https?://[^\s'\"`<>|;]+", str(command or ""))


def parse_tool_assets(tool: str, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract asset references from a tool call's arguments."""
    args = arguments if isinstance(arguments, dict) else {}
    assets: list[dict[str, Any]] = []
    if tool == "http_request":
        parsed = _split_url(str(args.get("url") or ""))
        if parsed is not None:
            host, path, params = parsed
            method = str(args.get("method") or "GET").upper()
            params.extend(_body_params(args.get("body")))
            assets.append({"kind": "endpoint", "host": host, "method": method,
                           "path": path, "params": params,
                           "url": str(args.get("url") or "")})
    elif tool == "browser":
        parsed = _split_url(str(args.get("url") or ""))
        if parsed is not None:
            host, path, params = parsed
            assets.append({"kind": "endpoint", "host": host, "method": "GET",
                           "path": path, "params": params,
                           "url": str(args.get("url") or "")})
    elif tool in {"recon_surface", "run_playbook"}:
        parsed = _split_url(str(args.get("url") or ""))
        if parsed is not None:
            host, path, params = parsed
            assets.append({"kind": "endpoint", "host": host, "method": "GET",
                           "path": path, "params": params,
                           "url": str(args.get("url") or "")})
    elif tool == "shell":
        for url in _shell_urls(str(args.get("command") or "")):
            parsed = _split_url(url)
            if parsed is not None:
                host, path, params = parsed
                assets.append({"kind": "endpoint", "host": host, "method": "GET",
                               "path": path, "params": params, "url": url})
    elif tool in {"read_file", "write_file"}:
        path = str(args.get("path") or "").strip()
        if path:
            assets.append({"kind": "file", "path": path})
    return assets


@dataclass
class GraphView:
    kind: str
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)

    def add_node(self, node_id: str, node_type: str, label: str,
                 **attributes: Any) -> dict[str, Any]:
        existing = self.nodes.get(node_id)
        if existing is None:
            node = {"id": node_id, "type": node_type, "label": label,
                    "attributes": dict(attributes)}
            self.nodes[node_id] = node
            return node
        existing["attributes"].update(attributes)
        if label:
            existing["label"] = label
        return existing

    def add_edge(self, source: str, target: str, relation: str,
                 **attributes: Any) -> dict[str, Any]:
        key = (source, target, relation)
        existing = self.edges.get(key)
        if existing is None:
            edge = {"source": source, "target": target, "relation": relation,
                    "attributes": dict(attributes)}
            self.edges[key] = edge
            return edge
        existing["attributes"].update(attributes)
        return existing

    def nodes_of_type(self, node_type: str) -> list[dict[str, Any]]:
        return [node for node in self.nodes.values()
                if node["type"] == node_type]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "nodes": [self.nodes[key] for key in sorted(self.nodes)],
            "edges": [self.edges[key] for key in sorted(self.edges)],
        }


@dataclass
class CoverageMatrix:
    rows: list[str] = field(default_factory=list)
    columns: tuple[str, ...] = TEST_CLASSES
    cells: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)

    def ensure_row(self, row: str) -> None:
        if row not in self.cells:
            self.rows.append(row)
            self.cells[row] = {
                column: {"status": "untested", "intents": [],
                         "findings": [], "tool_calls": 0,
                         "provenance": []}
                for column in self.columns
            }

    def mark(self, row: str, column: str, status: str, *,
             intent_id: str | None = None, finding_id: str | None = None,
             tool_calls: int = 0,
             provenance: str = "machine_observed") -> None:
        if column not in self.columns:
            raise ValueError(f"unknown test class {column!r}")
        if provenance not in {"machine_observed", "agent_reported"}:
            raise ValueError(f"unknown provenance {provenance!r}")
        self.ensure_row(row)
        cell = self.cells[row][column]
        if STATUS_RANK[status] > STATUS_RANK[cell["status"]]:
            cell["status"] = status
        if intent_id and intent_id not in cell["intents"]:
            cell["intents"].append(intent_id)
        if finding_id and finding_id not in cell["findings"]:
            cell["findings"].append(finding_id)
        cell["tool_calls"] += int(tool_calls)
        if provenance not in cell["provenance"]:
            cell["provenance"].append(provenance)

    def counts(self) -> dict[str, int]:
        counts = {status: 0 for status in STATUS_RANK}
        for row in self.rows:
            for column in self.columns:
                counts[self.cells[row][column]["status"]] += 1
        counts["total"] = len(self.rows) * len(self.columns)
        counts["covered"] = counts["tested"] + counts["finding"]
        return counts

    def uncovered(self, limit: int = 100) -> list[dict[str, str]]:
        items = []
        for row in self.rows:
            for column in self.columns:
                status = self.cells[row][column]["status"]
                if status in {"untested", "blocked"}:
                    items.append({"asset": row, "class": column,
                                  "status": status})
        return items[:limit]

    def to_dict(self) -> dict[str, Any]:
        counts = self.counts()
        total = counts["total"]
        provenance_counts = {"machine_observed": 0, "agent_reported": 0}
        for row in self.rows:
            for column in self.columns:
                for item in self.cells[row][column].get("provenance", []):
                    provenance_counts[item] = (
                        provenance_counts.get(item, 0) + 1)
        return {
            "rows": list(self.rows),
            "columns": list(self.columns),
            "cells": {row: {column: dict(self.cells[row][column])
                            for column in self.columns}
                      for row in self.rows},
            "counts": counts,
            "provenance_counts": provenance_counts,
            "coverage_ratio": round(counts["covered"] / total, 4) if total else 0.0,
            "uncovered": self.uncovered(),
        }


@dataclass
class HuntAnalysis:
    run_id: str
    asset_graph: GraphView
    exploration_graph: GraphView
    links: list[dict[str, Any]]
    matrix: CoverageMatrix
    summary: dict[str, Any]
    events: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "summary": self.summary,
            "matrix": self.matrix.to_dict(),
            "asset_graph": self.asset_graph.to_dict(),
            "exploration_graph": self.exploration_graph.to_dict(),
            "links": self.links,
            "events": self.events,
        }


def _select_run_id(events: list[Any], run_id: str | None) -> str:
    if run_id:
        return run_id
    for event in reversed(events):
        if event.event_type in {"hunt.started", "harness.run_created"} \
                and event.payload.get("run_id"):
            return str(event.payload["run_id"])
    return ""


def _event_in_run(event: Any, run_id: str) -> bool:
    if not run_id:
        return True
    return event.payload.get("run_id") == run_id


def analyze_hunt(store: Any, run_id: str | None = None,
                 events: list[Any] | None = None) -> HuntAnalysis:
    """Build both graphs and the coverage matrix for one hunt run."""
    if events is None:
        events = store.list_events(limit=1_000_000)
    selected_run = _select_run_id(events, run_id)
    events = [event for event in events if _event_in_run(event, selected_run)]

    asset = GraphView("asset")
    exploration = GraphView("exploration")
    links: list[dict[str, Any]] = []
    link_keys: set[tuple[str, str, str]] = set()
    matrix = CoverageMatrix()
    link_index: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_link(source: str, target: str, relation: str, **attributes: Any) -> None:
        key = (source, target, relation)
        existing = link_index.get(key)
        if existing is not None:
            existing["attributes"].update(attributes)
            return
        link = {"source": source, "target": target,
                "relation": relation, "attributes": dict(attributes)}
        link_index[key] = link
        links.append(link)

    intents: dict[str, dict[str, Any]] = {}
    intent_classes: dict[str, list[str]] = {}
    intent_assets: dict[str, set[str]] = {}
    pending_calls: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    endpoint_attempts: dict[str, dict[str, int]] = {}
    endpoint_seeded: set[str] = set()
    denied_count = 0
    rejected_count = 0
    tool_calls_count = 0
    findings_count = 0
    counts = {"facts": 0, "hints": 0, "reasons": 0, "notes": 0}
    goal = ""
    target = ""
    synthetic_id = "single"
    synthetic_ready = False

    def ensure_host(host: str, **attributes: Any) -> str:
        node_id = f"host:{host}"
        asset.add_node(node_id, "host", host, host=host, **attributes)
        return node_id

    def ensure_endpoint(host: str, method: str, path: str,
                        params: list[tuple[str, str]] | None = None,
                        *, seed: bool = False) -> str:
        row = endpoint_key(host, method, path)
        node_id = f"endpoint:{row}"
        host_id = ensure_host(host)
        asset.add_node(node_id, "endpoint", row, host=host, method=method,
                       path=path, row=row)
        asset.add_edge(host_id, node_id, "serves")
        if seed:
            endpoint_seeded.add(row)
        endpoint_attempts.setdefault(row, {"ok": 0, "denied": 0})
        for name, location in params or []:
            param_id = f"parameter:{row}:{name}"
            asset.add_node(param_id, "parameter", name, name=name,
                           location=location, endpoint=row)
            asset.add_edge(node_id, param_id, "accepts")
        return row

    def ensure_file(path: str) -> str:
        row = f"FILE {path}"
        node_id = f"file:{path}"
        asset.add_node(node_id, "file", path, path=path, row=row)
        endpoint_attempts.setdefault(row, {"ok": 0, "denied": 0})
        return row

    def ensure_evidence(sha: str, *, media_type: str = "") -> str:
        node_id = f"evidence:{sha}"
        asset.add_node(node_id, "evidence", sha[:12], sha256=sha,
                       media_type=media_type)
        return node_id

    def ensure_intent(intent_id: str, *, title: str = "", instruction: str = "",
                      reason: str = "", skill: str = "", specialist: str = "",
                      depends_on: list[str] | None = None,
                      status: str = "pending") -> str:
        node_id = f"intent:{intent_id}"
        record = intents.setdefault(intent_id, {
            "id": intent_id, "title": title, "instruction": instruction,
            "reason": reason, "skill": skill, "specialist": specialist,
            "depends_on": list(depends_on or []),
            "status": status, "attempts": 0, "facts_written": 0,
        })
        for key, value in (("title", title), ("instruction", instruction),
                           ("reason", reason), ("skill", skill),
                           ("specialist", specialist)):
            if value and not record.get(key):
                record[key] = value
        if depends_on is not None:
            record["depends_on"] = list(depends_on)
        if intent_id not in intent_classes:
            intent_classes[intent_id] = classify_intent(record)
        intent_assets.setdefault(intent_id, set())
        exploration.add_node(
            node_id, "intent", record.get("title") or intent_id,
            title=record.get("title", ""), instruction=record.get("instruction", ""),
            reason=record.get("reason", ""), skill=record.get("skill", ""),
            specialist=record.get("specialist", ""),
            status=record.get("status", status),
            attempts=record.get("attempts", 0),
            facts_written=record.get("facts_written", 0),
            classes=list(intent_classes[intent_id]),
            depends_on=list(record.get("depends_on", [])))
        return node_id

    def ensure_synthetic_intent() -> str:
        nonlocal synthetic_ready
        if not synthetic_ready:
            ensure_intent(synthetic_id, title="single-agent run",
                          instruction=goal or target, reason="single loop goal",
                          skill="")
            synthetic_ready = True
        return synthetic_id

    def resolve_intent(raw: str | None) -> str:
        if raw:
            return str(raw)
        return ensure_synthetic_intent()

    def mark_asset(row: str, intent_id: str, *, tool_calls: int = 0,
                   status: str = "tested") -> None:
        for column in intent_classes.get(intent_id) or ["other"]:
            matrix.mark(row, column, status, intent_id=intent_id,
                        tool_calls=tool_calls)

    for event in events:
        etype = event.event_type
        payload = event.payload or {}
        if etype == "hunt.started":
            goal = str(payload.get("goal") or "")
            target = str(payload.get("target") or "")
            for host in payload.get("scope") or []:
                ensure_host(str(host), in_scope=True)
            if target:
                parsed = _split_url(target)
                if parsed is not None:
                    host, path, params = parsed
                    ensure_host(host, in_scope=True)
                    row = ensure_endpoint(host, "GET", path, params, seed=True)
                    endpoint_seeded.add(row)
        elif etype == "harness.run_created":
            target = str(payload.get("target") or "")
            for host in payload.get("scope") or []:
                ensure_host(str(host).split("/")[0], in_scope=True)
        elif etype == "harness.intent_created":
            packet = payload.get("packet") or {}
            harness_intent_id = str(payload.get("intent_id") or "")
            if harness_intent_id:
                ensure_intent(
                    harness_intent_id,
                    title=str(packet.get("objective") or ""),
                    instruction=str(packet.get("objective") or ""),
                    status="pending")
        elif etype in {"harness.intent_claimed", "harness.intent_heartbeat",
                       "harness.intent_result", "harness.intent_reopened"}:
            harness_intent_id = str(payload.get("intent_id") or "")
            if not harness_intent_id:
                continue
            node_id = ensure_intent(harness_intent_id)
            record = intents[harness_intent_id]
            coverage_entries: list[Any] = []
            if etype == "harness.intent_claimed":
                record["status"] = "running"
                record["attempts"] = int(payload.get("attempt") or 0)
            elif etype == "harness.intent_heartbeat":
                record["status"] = "running"
                coverage_entries = payload.get("coverage_delta") or []
            elif etype == "harness.intent_reopened":
                record["status"] = "pending"
                record["blocked_reason"] = ""
            else:
                result = payload.get("result") or {}
                outcome = str(result.get("status") or "")
                record["status"] = (
                    "blocked" if outcome in {"held", "blocked"} else "done")
                record["result_summary"] = str(result.get("summary") or "")
                record["blocked_reason"] = "; ".join(
                    str(item) for item in result.get("blockers") or [])
                coverage_entries = result.get("coverage_delta") or []
            exploration.nodes[node_id]["attributes"].update({
                "status": record["status"],
                "attempts": record.get("attempts", 0),
                "blocked_reason": record.get("blocked_reason", ""),
                "result_summary": record.get("result_summary", ""),
            })
            for entry in coverage_entries:
                if not isinstance(entry, dict):
                    continue
                host = str(entry.get("host") or "").lower()
                if not host:
                    continue
                row = ensure_endpoint(
                    host, str(entry.get("method") or "GET").upper(),
                    normalize_path(str(entry.get("path") or "/")))
                intent_assets[harness_intent_id].add(row)
                add_link(node_id, f"endpoint:{row}", "touched",
                         tool="harness")
                test_class = str(entry.get("test_class") or "other")
                if test_class not in matrix.columns:
                    test_class = "other"
                # Harness coverage entries are self-reported by the worker
                # subagent; keep them distinguishable from tool-observed rows.
                matrix.mark(row, test_class,
                            str(entry.get("status") or "tested"),
                            intent_id=harness_intent_id,
                            provenance="agent_reported")
                endpoint_attempts.setdefault(
                    row, {"ok": 0, "denied": 0})["ok"] += 1
        elif etype == "harness.evidence_recorded":
            sha = str(payload.get("sha256") or "")
            if sha:
                evidence_node = ensure_evidence(
                    sha, media_type=str(payload.get("media_type") or ""))
                harness_intent_id = str(payload.get("intent_id") or "")
                if harness_intent_id:
                    ensure_intent(harness_intent_id)
                    add_link(f"intent:{harness_intent_id}", evidence_node, "observed")
        elif etype == "hunt.intent_created":
            intent_id: Any = str(payload.get("id") or "")
            if not intent_id:
                continue
            ensure_intent(intent_id, title=str(payload.get("title") or ""),
                          instruction=str(payload.get("instruction") or ""),
                          reason=str(payload.get("reason") or ""),
                          skill=str(payload.get("skill") or ""),
                          specialist=str(payload.get("specialist") or ""),
                          depends_on=[str(d) for d in payload.get("depends_on") or []],
                          status=str(payload.get("status") or "pending"))
        elif etype in {"hunt.intent_claimed", "hunt.intent_completed",
                       "hunt.intent_failed", "hunt.intent_blocked",
                       "hunt.intent_requeued"}:
            intent_id = str(payload.get("intent_id") or "")
            if not intent_id:
                continue
            record = intents.setdefault(intent_id, {
                "id": intent_id, "title": str(payload.get("title") or ""),
                "instruction": "", "reason": "", "skill": "",
                "specialist": "", "depends_on": [], "status": "pending",
                "attempts": 0, "facts_written": 0})
            if payload.get("title"):
                record["title"] = str(payload["title"])
            if etype == "hunt.intent_claimed":
                record["status"] = "running"
                record["attempts"] = int(payload.get("attempt") or
                                         record.get("attempts", 0))
            elif etype == "hunt.intent_completed":
                record["status"] = str(payload.get("status") or "done")
                record["facts_written"] = int(payload.get("facts_written") or 0)
                record["result_summary"] = str(payload.get("result_summary") or "")
            elif etype == "hunt.intent_failed":
                record["status"] = "failed"
                record["error"] = str(payload.get("error") or "")
            elif etype == "hunt.intent_blocked":
                record["status"] = "blocked"
                record["blocked_reason"] = str(payload.get("blocked_reason") or "")
            elif etype == "hunt.intent_requeued":
                record["status"] = "pending"
            node_id = ensure_intent(intent_id)
            exploration.nodes[node_id]["attributes"].update({
                "status": record["status"],
                "attempts": record.get("attempts", 0),
                "facts_written": record.get("facts_written", 0),
                "blocked_reason": record.get("blocked_reason", ""),
                "error": record.get("error", ""),
                "result_summary": record.get("result_summary", ""),
            })
            if record["status"] == "blocked":
                for row in intent_assets.get(intent_id, ()):
                    mark_asset(row, intent_id, status="blocked")
        elif etype == "hunt.intent_rejected":
            rejected_count += 1
            node_id = f"rejected:{event.seq}"
            exploration.add_node(
                node_id, "rejected_intent",
                str(payload.get("title") or "rejected"),
                title=str(payload.get("title") or ""),
                instruction=str(payload.get("instruction") or ""),
                reason=str(payload.get("reason") or ""),
                reason_code=str(payload.get("reason_code") or ""),
                message=str(payload.get("message") or ""))
        elif etype == "hunt.tool_call":
            tool = str(payload.get("tool") or "")
            arguments = payload.get("arguments") or {}
            tool_calls_count += 1
            raw_intent: Any = payload.get("intent_id")
            assets = parse_tool_assets(tool, arguments)
            intent_id = resolve_intent(raw_intent) if (raw_intent or assets) \
                else None
            if intent_id:
                intent_node = ensure_intent(intent_id)
                tool_node = f"tool:{tool}"
                exploration.add_node(tool_node, "tool", tool, name=tool,
                                     calls=0)
                edge = exploration.add_edge(intent_node, tool_node, "used",
                                            calls=0)
                edge["attributes"]["calls"] = edge["attributes"].get("calls", 0) + 1
            else:
                intent_node = ""
            touched_rows: list[str] = []
            for spec in assets:
                if spec["kind"] == "endpoint":
                    row = ensure_endpoint(spec["host"], spec["method"],
                                          spec["path"], spec.get("params"))
                    touched_rows.append(row)
                    asset_node = f"endpoint:{row}"
                else:
                    row = ensure_file(spec["path"])
                    touched_rows.append(row)
                    asset_node = f"file:{spec['path']}"
                if intent_id:
                    intent_assets[intent_id].add(row)
                    add_link(intent_node, asset_node, "touched", tool=tool)
                    mark_asset(row, intent_id, tool_calls=1)
            key = (tool, str(raw_intent or ""), str(payload.get("role") or ""))
            pending_calls.setdefault(key, []).append({
                "seq": event.seq, "tool": tool, "intent_id": intent_id,
                "rows": touched_rows, "arguments": arguments})
        elif etype == "hunt.tool_result":
            tool = str(payload.get("tool") or "")
            result = payload.get("result") or {}
            key = (tool, str(payload.get("intent_id") or ""),
                   str(payload.get("role") or ""))
            queue = pending_calls.get(key)
            call = queue.pop(0) if queue else None
            rows = list(call["rows"]) if call else []
            error = str(result.get("error") or "")
            if error in DENIED_ERRORS:
                for row in rows:
                    endpoint_attempts.setdefault(row, {"ok": 0, "denied": 0})["denied"] += 1
                    node = asset.nodes.get(f"endpoint:{row}")
                    if node is not None:
                        node["attributes"]["denied"] = True
            else:
                for row in rows:
                    endpoint_attempts.setdefault(row, {"ok": 0, "denied": 0})["ok"] += 1
            if not rows and result.get("url"):
                parsed = _split_url(str(result["url"]))
                if parsed is not None:
                    host, path, params = parsed
                    rows = [ensure_endpoint(host, "GET", path, params)]
            sha = str(result.get("evidence_sha256") or "")
            if sha:
                evidence_node = ensure_evidence(sha)
                for row in rows:
                    asset_node = (f"file:{row[5:]}" if row.startswith("FILE ")
                                  else f"endpoint:{row}")
                    if asset_node in asset.nodes:
                        asset.add_edge(asset_node, evidence_node,
                                       "observed_as")
                if call and call.get("intent_id"):
                    add_link(f"intent:{call['intent_id']}", evidence_node,
                             "observed")
        elif etype in {"hunt.fact", "hunt.hint", "hunt.reason", "hunt.note"}:
            kind = etype.split(".", 1)[1]
            counts[f"{kind}s"] = counts.get(f"{kind}s", 0) + 1
            entry_id = str(payload.get("id") or f"{kind}:{event.seq}")
            node_id = f"{kind}:{entry_id}"
            exploration.add_node(
                node_id, kind, str(payload.get("text") or "")[:80],
                text=str(payload.get("text") or ""),
                source=str(payload.get("source") or ""),
                confidence=str(payload.get("confidence") or ""),
                origin=str(payload.get("origin") or ""),
                evidence_sha256=str(payload.get("evidence_sha256") or ""),
                quote=str(payload.get("quote") or ""),
                intent_id=payload.get("intent_id"),
                role=payload.get("role"))
            intent_id = payload.get("intent_id")
            if intent_id:
                ensure_intent(str(intent_id))
                exploration.add_edge(f"intent:{intent_id}", node_id, "produced")
            sha = str(payload.get("evidence_sha256") or "")
            if sha:
                evidence_node = ensure_evidence(sha)
                add_link(node_id, evidence_node, "bound_to")
        elif etype in {"hunt.finding", "hunt.finding_upgraded",
                       "hunt.finding_duplicate"}:
            finding_id = str(payload.get("id") or f"finding:{event.seq}")
            if etype == "hunt.finding":
                findings_count += 1
            title = str(payload.get("title") or "")
            intent_id = payload.get("intent_id")
            classes = classify_text(" ".join(str(payload.get(k) or "") for k in
                                             ("title", "description",
                                              "verification_method")))
            if classes == ["other"] and intent_id in intent_classes:
                classes = intent_classes[intent_id]
            rows = sorted(intent_assets.get(str(intent_id), set())) if intent_id else []
            if not rows:
                rows = sorted(row for row in endpoint_seeded)
            finding_node = f"finding:{finding_id}"
            asset.add_node(finding_node, "finding", title or finding_id,
                           title=title, severity=str(payload.get("severity") or ""),
                           status=str(payload.get("status") or ""),
                           intent_id=intent_id,
                           evidence_sha256=str(payload.get("evidence_sha256") or ""))
            exploration.add_node(finding_node, "finding", title or finding_id,
                                 title=title,
                                 severity=str(payload.get("severity") or ""),
                                 status=str(payload.get("status") or ""),
                                 intent_id=intent_id)
            if intent_id:
                ensure_intent(str(intent_id))
                exploration.add_edge(f"intent:{intent_id}", finding_node,
                                     "produced")
            duplicate_of = payload.get("duplicate_of")
            if duplicate_of:
                original = f"finding:{duplicate_of}"
                if original in asset.nodes:
                    asset.add_edge(finding_node, original, "duplicate_of")
                if original in exploration.nodes:
                    exploration.add_edge(finding_node, original,
                                         "duplicate_of")
            for row in rows:
                asset_node = (f"file:{row[5:]}" if row.startswith("FILE ")
                              else f"endpoint:{row}")
                if asset_node in asset.nodes:
                    asset.add_edge(asset_node, finding_node, "has_finding")
                for column in classes:
                    matrix.mark(row, column, "finding",
                                intent_id=str(intent_id) if intent_id else None,
                                finding_id=finding_id)
            sha = str(payload.get("evidence_sha256") or "")
            if sha:
                evidence_node = ensure_evidence(sha)
                asset.add_edge(finding_node, evidence_node, "proven_by")
        elif etype == "finding.reviewed":
            fid = str(payload.get("finding_id") or "")
            verdict = str(payload.get("verdict") or "")
            node = asset.nodes.get(f"finding:{fid}")
            if node is not None and verdict in {"downgrade_held", "reject"}:
                node["attributes"]["status"] = "held"
                node["attributes"]["held_reason"] = (
                    "reviewer: " + ", ".join(
                        str(r) for r in (payload.get("reasons") or [])))[:500]
        elif etype == "honeypot.findings_quarantined":
            intent_id = str(payload.get("intent_id") or "")
            if intent_id:
                for finding_node in asset.nodes.values():
                    if (finding_node.get("type") == "finding"
                            and str((finding_node.get("attributes") or {}).get(
                                "intent_id") or "") == intent_id):
                        finding_node.setdefault("attributes", {})["status"] = (
                            "suspected_decoy")
        elif etype == "surface.inventory":
            for host in payload.get("hosts") or []:
                normalized_host = str(host or "").strip().lower()
                if normalized_host:
                    ensure_host(normalized_host)
            for spec in payload.get("endpoints") or []:
                if not isinstance(spec, dict):
                    continue
                spec_host = str(spec.get("host") or "").strip().lower()
                if not spec_host:
                    continue
                spec_method = str(spec.get("method") or "GET").upper()
                spec_path = normalize_path(str(spec.get("path") or "/"))
                raw_params = spec.get("params") or []
                surface_params: list[tuple[str, str]] = []
                if isinstance(raw_params, (list, tuple)):
                    for param in raw_params:
                        if isinstance(param, dict):
                            name = str(param.get("name") or "").strip()
                            location = str(param.get("location") or "query")
                        elif isinstance(param, (list, tuple)) and param:
                            name = str(param[0] or "").strip()
                            location = str(param[1] if len(param) > 1
                                           else "query")
                        else:
                            name = str(param or "").strip()
                            location = "query"
                        if name:
                            surface_params.append((name, location))
                row = ensure_endpoint(spec_host, spec_method, spec_path,
                                      surface_params, seed=True)
                node = asset.nodes.get(f"endpoint:{row}")
                if node is not None:
                    source = str(spec.get("source") or "").strip()
                    if source:
                        node["attributes"]["surface_source"] = source
        elif etype == "hunt.scope_denied":
            denied_count += 1
            host = str(payload.get("host") or "")
            url = str(payload.get("url") or "")
            if not host and url:
                parsed = _split_url(url)
                host = parsed[0] if parsed else ""
            if host:
                ensure_host(host, denied=True)
            node_id = f"denial:{event.seq}"
            exploration.add_node(node_id, "denial", url or host,
                                 url=url, host=host,
                                 error=str(payload.get("error") or ""),
                                 intent_id=payload.get("intent_id"))
            if payload.get("intent_id"):
                ensure_intent(str(payload["intent_id"]))
                exploration.add_edge(f"intent:{payload['intent_id']}",
                                     node_id, "denied")
        elif etype == "hunt.loop_guard":
            node_id = f"loop_guard:{event.seq}"
            exploration.add_node(node_id, "loop_guard",
                                 str(payload.get("message") or "loop guard"),
                                 kind=str(payload.get("kind") or ""),
                                 tool=str(payload.get("tool") or ""),
                                 count=int(payload.get("count") or 0),
                                 block=bool(payload.get("block")))
            if payload.get("intent_id"):
                ensure_intent(str(payload["intent_id"]))
                exploration.add_edge(f"intent:{payload['intent_id']}",
                                     node_id, "triggered")
        elif etype == "hunt.planner_concluded":
            node_id = f"conclusion:{event.seq}"
            exploration.add_node(node_id, "conclusion",
                                 str(payload.get("summary") or "concluded"),
                                 summary=str(payload.get("summary") or ""),
                                 reason=str(payload.get("reason") or ""),
                                 goal_proven=bool(payload.get("goal_proven")))

    # Resolve dependency edges between intents.
    for intent_id, record in intents.items():
        for dep in record.get("depends_on") or []:
            dep_id = str(dep)
            if dep_id not in intents:
                match = next((iid for iid, rec in intents.items()
                              if rec.get("title") == dep_id), None)
                dep_id = match or dep_id
            if f"intent:{dep_id}" in exploration.nodes:
                exploration.add_edge(f"intent:{intent_id}", f"intent:{dep_id}",
                                     "depends_on")

    # Matrix rows: seeded endpoints, endpoints with at least one successful
    # observation, and any row with a finding; denied-only endpoints stay in
    # the asset graph but not in the coverage matrix.
    for row in endpoint_seeded:
        matrix.ensure_row(row)
    for row, attempts in endpoint_attempts.items():
        if attempts["ok"] > 0:
            matrix.ensure_row(row)
    keep: list[str] = []
    for row in matrix.rows:
        row_attempts = endpoint_attempts.get(row)
        has_finding = any(cell["status"] == "finding"
                          for cell in matrix.cells[row].values())
        if has_finding or row_attempts is None or row in endpoint_seeded \
                or row_attempts["ok"] > 0:
            keep.append(row)
    keep = sorted(set(keep))
    matrix.rows = keep
    matrix.cells = {row: matrix.cells[row] for row in keep}

    counts_matrix = matrix.counts()
    total = counts_matrix["total"]
    summary = {
        "run_id": selected_run,
        "goal": goal,
        "target": target,
        "assets": {
            "hosts": len(asset.nodes_of_type("host")),
            "endpoints": len(asset.nodes_of_type("endpoint")),
            "parameters": len(asset.nodes_of_type("parameter")),
            "files": len(asset.nodes_of_type("file")),
            "findings": len(asset.nodes_of_type("finding")),
            "evidence": len(asset.nodes_of_type("evidence")),
        },
        "exploration": {
            "intents": len(intents),
            "tool_calls": tool_calls_count,
            "facts": counts["facts"],
            "hints": counts["hints"],
            "reasons": counts["reasons"],
            "notes": counts["notes"],
            "denied_requests": denied_count,
            "rejected_intents": rejected_count,
            "loop_guards": len(exploration.nodes_of_type("loop_guard")),
        },
        "matrix": {
            "rows": len(matrix.rows),
            "columns": len(matrix.columns),
            "cells": total,
            "tested": counts_matrix["tested"],
            "finding": counts_matrix["finding"],
            "blocked": counts_matrix["blocked"],
            "untested": counts_matrix["untested"],
            "covered": counts_matrix["covered"],
            "coverage_ratio": round(counts_matrix["covered"] / total, 4)
            if total else 0.0,
            "uncovered": matrix.uncovered(limit=20),
        },
    }
    return HuntAnalysis(run_id=selected_run, asset_graph=asset,
                        exploration_graph=exploration, links=links,
                        matrix=matrix, summary=summary, events=len(events))


def format_matrix(analysis: HuntAnalysis, max_rows: int = 40) -> str:
    """Render a compact text matrix with status letters."""
    symbols = {"untested": ".", "tested": "T", "blocked": "B",
               "finding": "F"}
    columns = analysis.matrix.columns
    header = "asset".ljust(36) + " " + " ".join(c[:4].ljust(4)
                                                for c in columns)
    lines = [header]
    for row in analysis.matrix.rows[:max_rows]:
        cells = [symbols[analysis.matrix.cells[row][column]["status"]]
                 for column in columns]
        lines.append(row[:36].ljust(36) + " " + " ".join(c.ljust(4)
                                                         for c in cells))
    if len(analysis.matrix.rows) > max_rows:
        lines.append(f"... {len(analysis.matrix.rows) - max_rows} more rows")
    lines.append("legend: . untested  T tested  B blocked  F finding")
    return "\n".join(lines)
