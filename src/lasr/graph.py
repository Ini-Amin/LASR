from __future__ import annotations

import json
from collections import deque
from datetime import datetime, timezone
from typing import Any

from .models import GraphEdge, GraphNode
from .store import EventStore


class GraphProjection:
    """Typed SQLite graph projection rebuilt from canonical graph events."""

    def __init__(self, store: EventStore):
        self.store = store

    def apply_event(self, event_type: str, payload: dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        if event_type == "graph.node.upserted":
            attrs = json.dumps(payload.get("attributes", {}), sort_keys=True, separators=(",", ":"))
            with self.store._db:
                self.store._db.execute(
                    "INSERT INTO graph_nodes(node_id,node_type,label,attributes_json,source_revision,stale,updated_at) VALUES(?,?,?,?,?,0,?) "
                    "ON CONFLICT(node_id) DO UPDATE SET node_type=excluded.node_type,label=excluded.label,attributes_json=excluded.attributes_json,source_revision=excluded.source_revision,stale=0,updated_at=excluded.updated_at",
                    (payload["node_id"], payload["node_type"], payload["label"], attrs, payload.get("source_revision"), now))
        elif event_type == "graph.edge.upserted":
            attrs = json.dumps(payload.get("attributes", {}), sort_keys=True, separators=(",", ":"))
            with self.store._db:
                self.store._db.execute(
                    "INSERT INTO graph_edges(source_id,target_id,relation,attributes_json) VALUES(?,?,?,?) "
                    "ON CONFLICT(source_id,target_id,relation) DO UPDATE SET attributes_json=excluded.attributes_json",
                    (payload["source_id"], payload["target_id"], payload["relation"], attrs))
        elif event_type == "graph.node.stale_marked":
            with self.store._db:
                self.store._db.execute("UPDATE graph_nodes SET stale=1,updated_at=? WHERE node_id=? AND source_revision IS NOT NULL AND source_revision != ?",
                                       (now, payload["node_id"], payload["current_revision"]))

    def rebuild(self) -> None:
        with self.store._db:
            self.store._db.execute("DELETE FROM graph_edges")
            self.store._db.execute("DELETE FROM graph_nodes")
        cursor = 0
        while True:
            batch = self.store.list_events(after_seq=cursor, limit=1000)
            if not batch:
                break
            for event in batch:
                self.apply_event(event.event_type, event.payload)
                cursor = event.seq

    def upsert_node(self, node_id: str, node_type: str, label: str,
                    attributes: dict[str, Any] | None = None, source_revision: str | None = None) -> GraphNode:
        if not node_id or not node_type:
            raise ValueError("node_id and node_type are required")
        payload = {"node_id": node_id, "node_type": node_type, "label": label,
                   "attributes": attributes or {}, "source_revision": source_revision}
        self.store.append("graph.node.upserted", payload)
        self.apply_event("graph.node.upserted", payload)
        return self.get_node(node_id)  # type: ignore[return-value]

    def get_node(self, node_id: str) -> GraphNode | None:
        row = self.store._db.execute("SELECT * FROM graph_nodes WHERE node_id=?", (node_id,)).fetchone()
        if row is None:
            return None
        return GraphNode(row["node_id"], row["node_type"], row["label"], json.loads(row["attributes_json"]),
                         row["source_revision"], bool(row["stale"]))

    def add_edge(self, source_id: str, target_id: str, relation: str,
                 attributes: dict[str, Any] | None = None) -> GraphEdge:
        payload = {"source_id": source_id, "target_id": target_id, "relation": relation, "attributes": attributes or {}}
        self.store.append("graph.edge.upserted", payload)
        self.apply_event("graph.edge.upserted", payload)
        return GraphEdge(source_id, target_id, relation, attributes or {})

    def mark_revision_stale(self, source_id: str, current_revision: str) -> int:
        payload = {"node_id": source_id, "current_revision": current_revision}
        self.store.append("graph.node.stale_marked", payload)
        before = self.get_node(source_id)
        self.apply_event("graph.node.stale_marked", payload)
        after = self.get_node(source_id)
        return int(before is not None and after is not None and before.stale != after.stale)

    def distance_map(self, start_ids: list[str] | tuple[str, ...], max_depth: int = 2) -> dict[str, int]:
        """Return shortest undirected edge distance from any seed, bounded by max_depth."""
        if max_depth < 0:
            raise ValueError("max_depth must be non-negative")
        distances: dict[str, int] = {}
        queue = deque()
        for node_id in start_ids:
            if self.get_node(node_id) is not None and node_id not in distances:
                distances[node_id] = 0
                queue.append(node_id)
        while queue:
            current = queue.popleft()
            depth = distances[current]
            if depth >= max_depth:
                continue
            rows = self.store._db.execute(
                "SELECT source_id,target_id FROM graph_edges WHERE source_id=? OR target_id=?",
                (current, current)).fetchall()
            for row in rows:
                other = row["target_id"] if row["source_id"] == current else row["source_id"]
                if other not in distances:
                    distances[other] = depth + 1
                    queue.append(other)
        return distances

    def neighborhood(self, start_id: str, depth: int = 1, limit: int = 100) -> list[GraphNode]:
        if depth < 0 or limit < 1:
            raise ValueError("depth must be >= 0 and limit must be >= 1")
        distances = self.distance_map([start_id], max_depth=depth)
        ordered = sorted(distances.items(), key=lambda pair: (pair[1], pair[0]))[:limit]
        return [node for node_id, _ in ordered if (node := self.get_node(node_id)) is not None]
