"""Deterministic state graph projection over the hunt event ledger.

The state graph links runs, intents, tool calls, evidence blobs, findings,
blackboard entries, identities, canary signals, and OOB tokens/interactions
using only recorded events. It is read-only and bounded: no network calls,
no target content parsing beyond recorded payload fields, and hard caps on
nodes and edges so a long run cannot grow the projection without limit.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DEFAULT_MAX_NODES = 2000
DEFAULT_MAX_EDGES = 4000


@dataclass
class StateGraph:
    run_id: str = ""
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict)
    truncated: bool = False
    max_nodes: int = DEFAULT_MAX_NODES
    max_edges: int = DEFAULT_MAX_EDGES

    def add_node(self, node_id: str, node_type: str, label: str,
                 **attributes: Any) -> dict[str, Any] | None:
        existing = self.nodes.get(node_id)
        if existing is not None:
            existing["attributes"].update(attributes)
            if label:
                existing["label"] = label
            return existing
        if len(self.nodes) >= self.max_nodes:
            self.truncated = True
            return None
        node = {"id": node_id, "type": node_type, "label": label[:200],
                "attributes": dict(attributes)}
        self.nodes[node_id] = node
        return node

    def add_edge(self, source: str, target: str, relation: str,
                 **attributes: Any) -> dict[str, Any] | None:
        if source not in self.nodes or target not in self.nodes:
            return None
        key = (source, target, relation)
        existing = self.edges.get(key)
        if existing is not None:
            existing["attributes"].update(attributes)
            return existing
        if len(self.edges) >= self.max_edges:
            self.truncated = True
            return None
        edge = {"source": source, "target": target, "relation": relation,
                "attributes": dict(attributes)}
        self.edges[key] = edge
        return edge

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for node in self.nodes.values():
            counts[node["type"]] = counts.get(node["type"], 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "nodes": [self.nodes[key] for key in sorted(self.nodes)],
            "edges": [self.edges[key] for key in sorted(self.edges)],
            "counts": self.counts(),
            "truncated": self.truncated,
            "max_nodes": self.max_nodes,
            "max_edges": self.max_edges,
        }


def _select_run_id(events: list[Any], run_id: str | None) -> str:
    if run_id:
        return run_id
    for event in reversed(events):
        if event.event_type == "hunt.started" and event.payload.get("run_id"):
            return str(event.payload["run_id"])
    for event in reversed(events):
        if event.payload.get("run_id"):
            return str(event.payload["run_id"])
    return ""


def _event_in_run(event: Any, run_id: str) -> bool:
    if not run_id:
        return True
    return event.payload.get("run_id") == run_id


def build_state_graph(store: Any, run_id: str | None = None,
                      events: list[Any] | None = None,
                      *, max_nodes: int = DEFAULT_MAX_NODES,
                      max_edges: int = DEFAULT_MAX_EDGES) -> StateGraph:
    if max_nodes < 1 or max_edges < 1:
        raise ValueError("max_nodes and max_edges must be positive")
    if events is None:
        events = store.list_events(limit=1_000_000)
    selected_run = _select_run_id(events, run_id)
    run_events = [event for event in events
                  if _event_in_run(event, selected_run)]
    graph = StateGraph(run_id=selected_run, max_nodes=max_nodes,
                       max_edges=max_edges)
    run_node = ""
    if selected_run and run_events:
        node = graph.add_node(f"run:{selected_run}", "run",
                              str(selected_run), run_id=selected_run)
        run_node = node["id"] if node else ""

    pending_calls: dict[str, list[str]] = {}

    def ensure_evidence(digest: str) -> str:
        digest = str(digest or "")
        if not digest:
            return ""
        node = graph.add_node(f"evidence:{digest}", "evidence",
                              digest[:12], sha256=digest)
        return node["id"] if node else ""

    def ensure_intent(intent_id: str, title: str = "") -> str:
        intent_id = str(intent_id or "")
        if not intent_id:
            return ""
        node = graph.add_node(f"intent:{intent_id}", "intent",
                              title or intent_id, intent_id=intent_id)
        if node and run_node:
            graph.add_edge(run_node, node["id"], "has_intent")
        return node["id"] if node else ""

    def ensure_identity(name: str) -> str:
        name = str(name or "")
        if not name:
            return ""
        node = graph.add_node(f"identity:{name}", "identity", name,
                              identity=name)
        return node["id"] if node else ""

    for event in run_events:
        etype = event.event_type
        payload = event.payload or {}
        seq = event.seq
        if etype == "hunt.started":
            if not run_node:
                node = graph.add_node(f"run:{selected_run or 'run'}", "run",
                                      str(payload.get("goal") or selected_run),
                                      goal=payload.get("goal"),
                                      target=payload.get("target"))
                run_node = node["id"] if node else ""
            elif run_node:
                graph.add_node(run_node, "run",
                               str(payload.get("goal") or selected_run),
                               goal=payload.get("goal"),
                               target=payload.get("target"))
        elif etype == "hunt.intent_created":
            intent_id = str(payload.get("intent_id") or payload.get("id") or "")
            node_id = ensure_intent(intent_id, str(payload.get("title") or ""))
            if node_id:
                graph.add_node(node_id, "intent",
                               str(payload.get("title") or intent_id),
                               intent_id=intent_id,
                               status=str(payload.get("status") or "pending"),
                               skill=payload.get("skill"),
                               specialist=payload.get("specialist"))
        elif etype in {"hunt.intent_completed", "hunt.intent_blocked"}:
            intent_id = str(payload.get("intent_id") or "")
            node_id = ensure_intent(intent_id, str(payload.get("title") or ""))
            if node_id:
                attrs: dict[str, Any] = {
                    "status": str(payload.get("status") or
                                  ("blocked" if etype.endswith("blocked")
                                   else "done"))}
                if payload.get("blocked_reason"):
                    attrs["blocked_reason"] = str(payload["blocked_reason"])[:500]
                graph.add_node(node_id, "intent", "", **attrs)
        elif etype == "hunt.tool_call":
            tool = str(payload.get("tool") or "")
            node = graph.add_node(f"call:{seq}", "tool_call", tool,
                                  tool=tool, role=payload.get("role"),
                                  intent_id=payload.get("intent_id"),
                                  call_id=payload.get("call_id"))
            if node is None:
                continue
            node_id = node["id"]
            intent_id = str(payload.get("intent_id") or "")
            if intent_id:
                intent_node = ensure_intent(intent_id)
                graph.add_edge(intent_node, node_id, "called")
            elif run_node:
                graph.add_edge(run_node, node_id, "called")
            key = str(payload.get("call_id") or tool)
            pending_calls.setdefault(key, []).append(node_id)
        elif etype == "hunt.tool_result":
            tool = str(payload.get("tool") or "")
            key = str(payload.get("call_id") or tool)
            stack = pending_calls.get(key) or pending_calls.get(tool) or []
            call_node = stack.pop() if stack else ""
            if call_node:
                graph.add_node(call_node, "tool_call", tool,
                               status=str(payload.get("status") or ""))
            result = payload.get("result")
            if not isinstance(result, dict):
                result = {}
            digest = str(result.get("evidence_sha256") or "")
            evidence_node = ensure_evidence(digest)
            if call_node and evidence_node:
                graph.add_edge(call_node, evidence_node, "produced_evidence",
                               tool=tool)
            identity_name = str(result.get("identity") or "")
            if identity_name:
                identity_node = ensure_identity(identity_name)
                if call_node and identity_node:
                    graph.add_edge(call_node, identity_node, "used_identity")
        elif etype == "hunt.finding":
            finding_id = str(payload.get("id") or f"seq{seq}")
            node = graph.add_node(f"finding:{finding_id}", "finding",
                                  str(payload.get("title") or finding_id),
                                  finding_id=finding_id,
                                  severity=payload.get("severity"),
                                  status=payload.get("status"),
                                  intent_id=payload.get("intent_id"))
            if node is None:
                continue
            finding_node = node["id"]
            intent_id = str(payload.get("intent_id") or "")
            if intent_id:
                graph.add_edge(ensure_intent(intent_id), finding_node, "found")
            evidence_node = ensure_evidence(
                str(payload.get("evidence_sha256") or ""))
            if evidence_node:
                graph.add_edge(finding_node, evidence_node, "bound_evidence")
            control_node = ensure_evidence(
                str(payload.get("negative_control_sha256") or ""))
            if control_node:
                graph.add_edge(finding_node, control_node,
                               "negative_control")
        elif etype in {"hunt.fact", "hunt.hint", "hunt.reason", "hunt.note"}:
            kind = etype.split(".", 1)[1]
            entry_id = str(payload.get("id") or f"seq{seq}")
            node = graph.add_node(f"entry:{entry_id}", kind,
                                  str(payload.get("text") or "")[:160],
                                  kind=kind, entry_id=entry_id,
                                  intent_id=payload.get("intent_id"))
            if node is None:
                continue
            entry_node = node["id"]
            intent_id = str(payload.get("intent_id") or "")
            if intent_id:
                graph.add_edge(ensure_intent(intent_id), entry_node, "wrote")
            evidence_node = ensure_evidence(
                str(payload.get("evidence_sha256") or ""))
            if evidence_node:
                graph.add_edge(entry_node, evidence_node, "bound_evidence")
        elif etype == "identity.request":
            identity_node = ensure_identity(str(payload.get("identity") or ""))
            evidence_node = ensure_evidence(
                str(payload.get("evidence_sha256") or ""))
            if identity_node and evidence_node:
                graph.add_edge(identity_node, evidence_node, "requested",
                               status=payload.get("status"),
                               url=payload.get("url"))
        elif etype == "identity.diff":
            node = graph.add_node(f"diff:{seq}", "identity_diff",
                                  f"{payload.get('method', 'GET')} "
                                  f"{payload.get('url', '')}",
                                  method=payload.get("method"),
                                  url=payload.get("url"),
                                  different=payload.get("different"))
            if node is None:
                continue
            for name in payload.get("identities") or []:
                identity_node = ensure_identity(str(name))
                graph.add_edge(node["id"], identity_node, "compared")
            for response in payload.get("responses") or []:
                if not isinstance(response, dict):
                    continue
                evidence_node = ensure_evidence(
                    str(response.get("evidence_sha256") or ""))
                if evidence_node:
                    graph.add_edge(node["id"], evidence_node,
                                   "produced_evidence")
        elif etype == "canary.detected":
            signals = payload.get("signals") or []
            names = [str(sig.get("signal") or "") for sig in signals
                     if isinstance(sig, dict)]
            node = graph.add_node(f"canary:{seq}", "canary",
                                  ", ".join(names) or "canary",
                                  signals=names, status=payload.get("status"),
                                  url=payload.get("url"),
                                  source=payload.get("source"))
            if node is None:
                continue
            evidence_node = ensure_evidence(
                str(payload.get("evidence_sha256") or ""))
            if evidence_node:
                graph.add_edge(evidence_node, node["id"], "detected_on")
            identity_name = str(payload.get("identity") or "")
            if identity_name:
                graph.add_edge(ensure_identity(identity_name), node["id"],
                               "detected_on")
        elif etype == "oob.token":
            token = str(payload.get("token") or "")
            if not token:
                continue
            node = graph.add_node(f"oob_token:{token}", "oob_token",
                                  str(payload.get("label") or token),
                                  token=token,
                                  callback_url=payload.get("callback_url"))
            if node is None:
                continue
            if run_node:
                graph.add_edge(run_node, node["id"], "issued")
            intent_id = str(payload.get("intent_id") or "")
            if intent_id:
                graph.add_edge(ensure_intent(intent_id), node["id"], "issued")
        elif etype == "oob.interaction":
            token = str(payload.get("token") or "")
            node = graph.add_node(f"oob_interaction:{seq}", "oob_interaction",
                                  token or f"seq{seq}",
                                  token=token, url=payload.get("url"),
                                  snippet=payload.get("snippet"))
            if node is None:
                continue
            token_node = graph.nodes.get(f"oob_token:{token}")
            if token_node is not None:
                graph.add_edge(token_node["id"], node["id"], "correlated")
            evidence_node = ensure_evidence(
                str(payload.get("evidence_sha256") or ""))
            if evidence_node:
                graph.add_edge(evidence_node, node["id"], "observed_in")
        elif etype == "oob.poll":
            node = graph.add_node(f"oob_poll:{seq}", "oob_poll",
                                  str(payload.get("url") or f"seq{seq}"),
                                  url=payload.get("url"),
                                  status=payload.get("status"),
                                  count=payload.get("count"),
                                  new=payload.get("new"))
            if node is None:
                continue
            evidence_node = ensure_evidence(
                str(payload.get("evidence_sha256") or ""))
            if evidence_node:
                graph.add_edge(evidence_node, node["id"], "polled")
        elif etype == "finding.reviewed":
            finding_id = str(payload.get("finding_id") or "")
            finding_node = f"finding:{finding_id}"
            if finding_node not in graph.nodes:
                continue
            node = graph.add_node(f"review:{seq}", "review",
                                  str(payload.get("verdict") or "reviewed"),
                                  verdict=payload.get("verdict"),
                                  deterministic=payload.get("deterministic"),
                                  replay_verified=payload.get("replay_verified"))
            if node is None:
                continue
            graph.add_edge(finding_node, node["id"], "reviewed")
            graph.add_node(finding_node, "finding", "",
                           last_verdict=payload.get("verdict"))
    return graph


def retrieve_state_graph_context(store: Any, query_text: str, *,
                                 run_id: str | None = None,
                                 limit: int = 20) -> list[Any]:
    """Rank StateGraph nodes by query tokens and expand one-hop neighbors.

    Covers facts, findings, evidence, assets/intents, identities and OOB
    nodes recorded in the event ledger. Returned ContextItems keep provenance
    references so derived context never masquerades as proof.
    """
    import re

    from .models import ContextItem

    if limit < 1:
        raise ValueError("limit must be positive")
    tokens = {token.lower() for token in
              re.findall(r"[A-Za-z_][A-Za-z0-9_.:/-]{2,}", query_text or "")}
    graph = build_state_graph(store, run_id=run_id)
    if not tokens:
        return []
    adjacency: dict[str, set[str]] = {}
    for edge in graph.edges.values():
        adjacency.setdefault(edge["source"], set()).add(edge["target"])
        adjacency.setdefault(edge["target"], set()).add(edge["source"])
    scores: dict[str, float] = {}
    for node_id, node in graph.nodes.items():
        haystack = " ".join([
            str(node.get("label") or ""), str(node.get("type") or ""),
            str((node.get("attributes") or {}).get("text") or ""),
            str((node.get("attributes") or {}).get("title") or ""),
            str((node.get("attributes") or {}).get("url") or ""),
        ]).lower()
        matched = sum(1 for token in tokens if token in haystack)
        if matched:
            scores[node_id] = float(matched)
    if not scores:
        return []
    expanded = dict(scores)
    for seed_id, score in list(scores.items()):
        for neighbor in adjacency.get(seed_id, ()):
            expanded.setdefault(neighbor, max(0.25, score * 0.5))
    ordered = sorted(expanded.items(), key=lambda item: (-item[1], item[0]))[:limit]
    items: list[Any] = []
    for node_id, score in ordered:
        node = graph.nodes.get(node_id) or {}
        attrs = node.get("attributes") or {}
        parts = [str(node.get("label") or node_id), str(node.get("type") or "")]
        if attrs.get("text"):
            parts.append(str(attrs["text"])[:300])
        if attrs.get("evidence_sha256"):
            parts.append(f"evidence_sha256={attrs['evidence_sha256']}")
        refs = [node_id]
        if attrs.get("evidence_sha256"):
            refs.append(f"evidence:{attrs['evidence_sha256']}")
        items.append(ContextItem(
            item_id=node_id,
            category=str(node.get("type") or "state"),
            content=" | ".join(part for part in parts if part),
            relevance=round(min(1.0, score / max(1, len(tokens))), 4),
            confidence=0.8 if score >= 1 else 0.5,
            freshness=1.0,
            trust="derived_state_graph",
            provenance_refs=tuple(refs),
        ))
    return items
