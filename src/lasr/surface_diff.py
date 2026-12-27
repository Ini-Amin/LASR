"""Surface snapshot differential analyzer & cross-channel marker tracker.

Two deterministic capabilities built strictly on Python stdlib + EventStore:
1. ``diff_surface_snapshots(baseline, current)`` — compares two surface
   inventories (routes, parameters, JS chunks, GraphQL operations, role checks,
   client tokens, Server Actions) to highlight newly introduced endpoints and
   feature changes so testing focuses on fresh, low-duplicate code paths.
2. ``CrossChannelMarkerLedger`` — issues unique benign test markers bound to
   (endpoint, field, actor, channel) and scans subsequent responses, exports,
   blackboard facts, and OOB events to correlate second-order propagation
   across asynchronous or cross-tenant channels.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from .secret_hygiene import redact_value
from .store import EventStore
from .surface import project_surface

_MARKER_PREFIX = "lasrmk"
_MARKER_RE = re.compile(r"\blasrmk_[a-z0-9]{10,16}\b")


def _extract_snapshot_sets(snapshot: Mapping[str, Any]) -> dict[str, set[str]]:
    """Normalize either a SurfaceGraph dict or parse_response inventory."""
    endpoints: set[str] = set()
    hosts: set[str] = set()
    params: set[str] = set()
    chunks: set[str] = set()
    graphql_ops: set[str] = set()
    role_checks: set[str] = set()
    server_actions: set[str] = set()
    hints: set[str] = set()

    for h in snapshot.get("hosts") or ():
        if isinstance(h, str) and h.strip():
            hosts.add(h.strip().lower())

    rows = snapshot.get("endpoint_rows")
    if isinstance(rows, Mapping):
        for key, row in rows.items():
            endpoints.add(str(key))
            if isinstance(row, Mapping):
                for p in row.get("params") or ():
                    params.add(f"{key}:{p}")
    elif isinstance(snapshot.get("endpoints"), Sequence):
        for ep in snapshot.get("endpoints") or ():
            if isinstance(ep, Mapping):
                m = str(ep.get("method") or "GET").upper()
                host = str(ep.get("host") or "").lower()
                path = str(ep.get("path") or "/")
                ep_key = f"{m} {host}{path}"
                endpoints.add(ep_key)
                if host:
                    hosts.add(host)
                for p in ep.get("params") or ():
                    params.add(f"{ep_key}:{p}")
            elif isinstance(ep, str):
                endpoints.add(ep)

    spa = snapshot.get("spa_metadata")
    if isinstance(spa, Mapping):
        for c in spa.get("chunks") or ():
            chunks.add(str(c))
        for r in spa.get("routes") or ():
            endpoints.add(f"ROUTE {r}")
        for op in spa.get("graphql_operations") or ():
            if isinstance(op, Mapping):
                graphql_ops.add(f"{op.get('kind', 'op')}:{op.get('name', '')}")
            else:
                graphql_ops.add(str(op))
        for rc in spa.get("role_checks") or ():
            if isinstance(rc, Mapping):
                role_checks.add(f"{rc.get('kind', 'role')}:{rc.get('name', '')}")
            else:
                role_checks.add(str(rc))
        for act in spa.get("server_actions") or ():
            server_actions.add(str(act))

    for hint in snapshot.get("surface_hints") or ():
        if isinstance(hint, Mapping):
            hints.add(f"{hint.get('kind', 'hint')}:{hint.get('name', '')}")
        elif isinstance(hint, str):
            hints.add(hint)

    return {
        "hosts": hosts,
        "endpoints": endpoints,
        "params": params,
        "chunks": chunks,
        "graphql_ops": graphql_ops,
        "role_checks": role_checks,
        "server_actions": server_actions,
        "hints": hints,
    }


def diff_surface_snapshots(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare two surface snapshots and prioritize newly added attack surface."""
    base_sets = _extract_snapshot_sets(baseline)
    curr_sets = _extract_snapshot_sets(current)

    added: dict[str, list[str]] = {}
    removed: dict[str, list[str]] = {}
    for key in base_sets:
        added[key] = sorted(curr_sets[key] - base_sets[key])
        removed[key] = sorted(base_sets[key] - curr_sets[key])

    high_priority_new: list[dict[str, str]] = []
    high_keywords = (
        "admin", "pay", "billing", "refund", "transfer", "oauth", "sso",
        "invite", "role", "export", "webhook", "graphql", "upload", "token",
        "internal", "v2", "v3", "beta", "mutation",
    )
    for ep in added["endpoints"]:
        lowered = ep.lower()
        if any(kw in lowered for kw in high_keywords):
            high_priority_new.append({
                "kind": "endpoint",
                "target": ep,
                "reason": "newly introduced sensitive route since baseline",
            })
    for op in added["graphql_ops"]:
        high_priority_new.append({
            "kind": "graphql_op",
            "target": op,
            "reason": "new GraphQL operation not present in baseline",
        })
    for act in added["server_actions"]:
        high_priority_new.append({
            "kind": "server_action",
            "target": act,
            "reason": "new Server Action identifier since baseline",
        })

    total_added = sum(len(v) for v in added.values())
    total_removed = sum(len(v) for v in removed.values())
    return {
        "added": added,
        "removed": removed,
        "summary": {
            "total_added": total_added,
            "total_removed": total_removed,
            "new_endpoints": len(added["endpoints"]),
            "new_params": len(added["params"]),
            "new_graphql_ops": len(added["graphql_ops"]),
            "new_chunks": len(added["chunks"]),
            "high_priority_count": len(high_priority_new),
        },
        "high_priority_new": high_priority_new[:40],
    }


def diff_runs_surface(
    store: EventStore, baseline_run_id: str, current_run_id: str,
) -> dict[str, Any]:
    """Project and diff two runs stored in the same EventStore."""
    base_surf = project_surface(store, run_id=baseline_run_id).to_dict()
    curr_surf = project_surface(store, run_id=current_run_id).to_dict()
    result = diff_surface_snapshots(base_surf, curr_surf)
    result["baseline_run_id"] = baseline_run_id
    result["current_run_id"] = current_run_id
    return result


class CrossChannelMarkerLedger:
    """Issue unique benign markers and correlate second-order propagation.

    Markers follow ``lasrmk_<12hex>`` and are recorded as ``surface.marker_planted``
    events in ``EventStore`` so any later appearance in a different endpoint,
    actor context, export artifact, or OOB event produces a deterministic
    cross-channel correlation record.
    """

    def __init__(self, store: EventStore, run_id: str):
        self.store = store
        self.run_id = str(run_id)

    def issue_marker(
        self,
        *,
        source_endpoint: str,
        field: str,
        channel: str = "http_body",
        actor: str = "user_a",
        note: str = "",
    ) -> dict[str, Any]:
        token = f"{_MARKER_PREFIX}_{secrets.token_hex(6)}"
        payload = redact_value({
            "run_id": self.run_id,
            "marker": token,
            "source_endpoint": str(source_endpoint),
            "field": str(field),
            "channel": str(channel),
            "actor": str(actor),
            "note": str(note)[:200],
            "issued_at": round(time.time(), 3),
        })
        self.store.append(
            "surface.marker_planted", payload,
            idempotency_key=f"marker:plant:{self.run_id}:{token}",
        )
        return payload

    def list_markers(self) -> dict[str, dict[str, Any]]:
        markers: dict[str, dict[str, Any]] = {}
        for ev in self.store.list_events(limit=1_000_000):
            if ev.event_type != "surface.marker_planted":
                continue
            p = ev.payload or {}
            if p.get("run_id") == self.run_id and p.get("marker"):
                markers[str(p["marker"])] = dict(p)
        return markers

    def scan_observation(
        self,
        *,
        sink_endpoint: str,
        body_text: str,
        sink_channel: str = "http_response",
        sink_actor: str = "user_a",
        evidence_sha256: str = "",
    ) -> list[dict[str, Any]]:
        """Scan observed content for previously issued markers and log hits."""
        found_tokens = sorted(set(_MARKER_RE.findall(str(body_text or ""))))
        if not found_tokens:
            return []
        planted = self.list_markers()
        hits: list[dict[str, Any]] = []
        for token in found_tokens:
            origin = planted.get(token)
            if origin is None:
                continue
            cross_endpoint = origin["source_endpoint"] != str(sink_endpoint)
            cross_actor = (
                bool(origin.get("actor"))
                and bool(sink_actor)
                and origin["actor"] != sink_actor
            )
            cross_channel = origin["channel"] != str(sink_channel)
            classification = (
                "cross_actor_second_order" if cross_actor
                else "cross_channel_second_order" if (cross_endpoint or cross_channel)
                else "same_endpoint_reflection"
            )
            hit = {
                "run_id": self.run_id,
                "marker": token,
                "classification": classification,
                "cross_actor": cross_actor,
                "cross_endpoint": cross_endpoint,
                "cross_channel": cross_channel,
                "origin": {
                    "endpoint": origin["source_endpoint"],
                    "field": origin["field"],
                    "channel": origin["channel"],
                    "actor": origin["actor"],
                },
                "sink": {
                    "endpoint": str(sink_endpoint),
                    "channel": str(sink_channel),
                    "actor": str(sink_actor),
                    "evidence_sha256": str(evidence_sha256),
                },
            }
            dedupe = hashlib.sha256(
                json.dumps(hit, sort_keys=True).encode("utf-8")
            ).hexdigest()[:16]
            self.store.append(
                "surface.marker_hit", hit,
                idempotency_key=f"marker:hit:{self.run_id}:{dedupe}",
            )
            hits.append(hit)
        return hits

    def summary(self) -> dict[str, Any]:
        planted = self.list_markers()
        hits: list[dict[str, Any]] = []
        for ev in self.store.list_events(limit=1_000_000):
            if ev.event_type != "surface.marker_hit":
                continue
            p = ev.payload or {}
            if p.get("run_id") == self.run_id:
                hits.append(dict(p))
        return {
            "run_id": self.run_id,
            "markers_planted": len(planted),
            "hits_count": len(hits),
            "cross_actor_hits": [h for h in hits if h.get("cross_actor")],
            "second_order_hits": [
                h for h in hits
                if h.get("cross_endpoint") or h.get("cross_channel")
            ],
            "hits": hits,
        }


def add_surface_diff_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register ``lasr surface-diff`` CLI command."""
    p = sub.add_parser(
        "surface-diff",
        help="compare two surface snapshots or runs to highlight newly added routes/ops",
    )
    p.add_argument("--db", default="lasr.db", help="SQLite event database path")
    p.add_argument("--baseline-run", default=None, help="baseline run id in --db")
    p.add_argument("--current-run", default=None, help="current run id in --db")
    p.add_argument("--baseline-file", default=None, help="baseline snapshot JSON path")
    p.add_argument("--current-file", default=None, help="current snapshot JSON path")
    p.add_argument("--json", action="store_true", help="emit JSON diff")


def cmd_surface_diff(args: argparse.Namespace) -> None:
    if args.baseline_file and args.current_file:
        base_obj = json.loads(Path(args.baseline_file).read_text(encoding="utf-8"))
        curr_obj = json.loads(Path(args.current_file).read_text(encoding="utf-8"))
        diff = diff_surface_snapshots(base_obj, curr_obj)
    elif args.baseline_run and args.current_run:
        store = EventStore(args.db)
        try:
            diff = diff_runs_surface(store, args.baseline_run, args.current_run)
        finally:
            store.close()
    else:
        raise ValueError(
            "surface-diff requires either --baseline-run/--current-run "
            "or --baseline-file/--current-file"
        )
    if args.json:
        print(json.dumps(diff, indent=2, sort_keys=True))
        return
    s = diff["summary"]
    print(
        f"surface-diff: +{s['total_added']} added, -{s['total_removed']} removed "
        f"(new endpoints={s['new_endpoints']}, graphql={s['new_graphql_ops']}, "
        f"high_priority={s['high_priority_count']})"
    )
    for item in diff["high_priority_new"]:
        print(f"  [{item['kind']}] {item['target']}  ({item['reason']})")
