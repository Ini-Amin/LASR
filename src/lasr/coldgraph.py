"""Coldgraph lossy digest with expandable event references.

The digest keeps compact summaries of a run's event stream plus bounded
references (event sequence and hash) so a planner or operator can expand one
cluster back to original events from the append-only ledger. Nothing here
rewrites the ledger or contacts the network. Clean-room concept from the
BaaRai coldgraph scan notes (AGPL-3.0); no upstream code copied.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from .store import select_run_id

MAX_EVENTS = 2000
MAX_EXPAND = 100
CLUSTER_BY_PREFIX = {
    "hunt.": "hunt", "harness.": "harness", "gate.": "gate",
    "identity.": "identity", "finding.": "finding", "knowledge.": "knowledge",
    "codemode.": "codemode", "script.": "script", "budget.": "budget",
}


def _cluster(event_type: str) -> str:
    for prefix, name in CLUSTER_BY_PREFIX.items():
        if event_type.startswith(prefix):
            return name
    return "other"


def build_coldgraph(store: Any, run_id: str | None = None, *,
                    max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Build a bounded lossy digest with expandable seq/hash references."""
    events = store.list_events(limit=1_000_000)
    selected = select_run_id(events, run_id)
    run_events = [e for e in events
                  if str((getattr(e, "payload", None) or {}).get("run_id") or "") == selected]
    run_events = run_events[:max(1, min(int(max_events), MAX_EVENTS))]
    clusters: dict[str, dict[str, Any]] = {}
    references: list[dict[str, Any]] = []
    for event in run_events:
        etype = str(getattr(event, "event_type", "") or "")
        seq = int(getattr(event, "seq", 0) or 0)
        event_hash = str(getattr(event, "event_hash", "") or "")
        name = _cluster(etype)
        record = clusters.setdefault(name, {
            "events": 0, "types": Counter(), "first_seq": seq,
            "last_seq": seq, "refs": []})
        record["events"] += 1
        record["types"][etype] += 1
        record["last_seq"] = seq
        ref = f"{name}:{seq}"
        record["refs"].append(ref)
        references.append({"ref": ref, "seq": seq, "event_type": etype,
                           "event_hash": event_hash})
    digest_payload = {
        "run_id": selected,
        "clusters": {
            name: {"events": data["events"],
                   "types": dict(sorted(data["types"].items())),
                   "first_seq": data["first_seq"],
                   "last_seq": data["last_seq"],
                   "refs": data["refs"][:20]}
            for name, data in sorted(clusters.items())},
    }
    import hashlib
    import json
    digest_id = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True,
                   separators=(",", ":")).encode("utf-8")).hexdigest()[:16]
    return {
        "schema_version": 1,
        "digest_id": digest_id,
        "run_id": selected,
        "events": len(run_events),
        "clusters": digest_payload["clusters"],
        "expand_refs": references[:MAX_EVENTS],
    }


def expand_digest(store: Any, report: dict[str, Any], ref: str,
                  *, limit: int = MAX_EXPAND) -> list[dict[str, Any]]:
    """Expand one digest reference back to bounded original events."""
    wanted = [item for item in (report.get("expand_refs") or [])
              if str(item.get("ref")) == str(ref)]
    if not wanted:
        raise ValueError(f"unknown digest reference {ref!r}")
    seqs = {int(item["seq"]) for item in wanted}
    cap = max(1, min(int(limit), MAX_EXPAND))
    events = store.list_events(limit=1_000_000)
    return [{
        "seq": int(e.seq), "event_type": str(e.event_type),
        "payload": dict(e.payload or {}),
        "event_hash": str(getattr(e, "event_hash", "") or ""),
    } for e in events if int(getattr(e, "seq", 0)) in seqs][:cap]


def format_coldgraph(report: dict[str, Any]) -> str:
    lines = [f"coldgraph: run={report.get('run_id') or '(none)'} "
             f"digest={report.get('digest_id')} events={report.get('events')}"]
    for name, data in (report.get("clusters") or {}).items():
        lines.append(f"  {name:10} {data['events']:>4} events "
                     f"seq={data['first_seq']}..{data['last_seq']} "
                     f"refs={len(data['refs'])}")
    return "\n".join(lines)
