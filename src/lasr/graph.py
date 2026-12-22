from __future__ import annotations

import contextlib
import json
from collections import deque
from datetime import datetime, timezone
from typing import Any

from .models import EventRecord, GraphEdge, GraphNode
from .store import EventStore


class GraphProjection:
    """Replayable, typed graph projection derived from canonical events."""

    def __init__(self, store: EventStore, graph_kind: str = "generic"):
        if not graph_kind:
            raise ValueError("graph_kind is required")
        self.store = store
        self.graph_kind = graph_kind
        self.projection_name = f"graph:{graph_kind}"

    def _assert_node_id_available(self, node_id: str) -> None:
        with self.store._lock:
            row = self.store._db.execute("SELECT graph_kind FROM graph_nodes WHERE node_id=?", (node_id,)).fetchone()
        if row is not None and row["graph_kind"] != self.graph_kind:
            raise ValueError(f"node ID {node_id!r} already belongs to graph {row['graph_kind']!r}")

    def apply_event(self, event_type: str, payload: dict[str, Any], created_at: str | None = None,
                    *, commit: bool = True) -> None:
        kind = payload.get("graph_kind", "generic")
        if kind != self.graph_kind:
            return
        event_time = created_at or datetime.now(timezone.utc).isoformat()
        write_ctx = self.store._db if commit else contextlib.nullcontext()
        with self.store._lock:
            if event_type == "graph.node.upserted":
                existing = self.store._db.execute(
                    "SELECT graph_kind FROM graph_nodes WHERE node_id=?", (payload["node_id"],)).fetchone()
                if existing is not None and existing["graph_kind"] != kind:
                    raise ValueError(f"node ID {payload['node_id']!r} conflicts with another graph kind")
                attrs = json.dumps(payload.get("attributes", {}), sort_keys=True, separators=(",", ":"))
                with write_ctx:
                    self.store._db.execute(
                        "INSERT INTO graph_nodes(node_id,node_type,label,attributes_json,source_revision,stale,updated_at,graph_kind) "
                        "VALUES(?,?,?,?,?,0,?,?) ON CONFLICT(node_id) DO UPDATE SET "
                        "node_type=excluded.node_type,label=excluded.label,attributes_json=excluded.attributes_json,"
                        "source_revision=excluded.source_revision,stale=0,updated_at=excluded.updated_at,graph_kind=excluded.graph_kind",
                        (payload["node_id"], payload["node_type"], payload["label"], attrs,
                         payload.get("source_revision"), event_time, kind))
            elif event_type == "graph.edge.upserted":
                attrs = json.dumps(payload.get("attributes", {}), sort_keys=True, separators=(",", ":"))
                with write_ctx:
                    self.store._db.execute(
                        "INSERT INTO graph_edges(source_id,target_id,relation,attributes_json,graph_kind) VALUES(?,?,?,?,?) "
                        "ON CONFLICT(source_id,target_id,relation) DO UPDATE SET attributes_json=excluded.attributes_json,graph_kind=excluded.graph_kind",
                        (payload["source_id"], payload["target_id"], payload["relation"], attrs, kind))
            elif event_type == "graph.node.stale_marked":
                with write_ctx:
                    self.store._db.execute(
                        "UPDATE graph_nodes SET stale=1,updated_at=? WHERE node_id=? AND graph_kind=? "
                        "AND source_revision IS NOT NULL AND source_revision != ?",
                        (event_time, payload["node_id"], kind, payload["current_revision"]))
            elif event_type == "graph.node.deleted":
                node_id = payload["node_id"]
                with write_ctx:
                    self.store._db.execute(
                        "DELETE FROM graph_edges WHERE graph_kind=? AND (source_id=? OR target_id=?)",
                        (kind, node_id, node_id))
                    self.store._db.execute("DELETE FROM graph_nodes WHERE node_id=? AND graph_kind=?", (node_id, kind))

    def apply_record(self, event: EventRecord, *, commit: bool = True) -> None:
        self.apply_event(event.event_type, event.payload, event.created_at,
                         commit=commit)

    def _last_seq(self) -> int:
        with self.store._lock:
            row = self.store._db.execute(
                "SELECT last_seq FROM projection_offsets WHERE projection_name=?", (self.projection_name,)).fetchone()
        return int(row["last_seq"]) if row else 0

    @property
    def last_projected_seq(self) -> int:
        return self._last_seq()

    def _set_last_seq(self, seq: int) -> None:
        with self.store._lock:
            with self.store._db:
                self.store._db.execute(
                    "INSERT INTO projection_offsets(projection_name,last_seq) VALUES(?,?) "
                    "ON CONFLICT(projection_name) DO UPDATE SET last_seq=excluded.last_seq",
                    (self.projection_name, seq))

    def set_projection_offset(self, seq: int) -> None:
        if seq < 0:
            raise ValueError("projection offset cannot be negative")
        self._set_last_seq(seq)

    def project_pending(self, batch_size: int = 500) -> int:
        """Apply unapplied events atomically with their projection offset."""
        if batch_size < 1:
            raise ValueError("batch_size must be positive")
        cursor = self._last_seq()
        applied = 0
        while True:
            batch = self.store.list_events(after_seq=cursor, limit=batch_size)
            if not batch:
                break
            for event in batch:
                with self.store._lock:
                    self.store._db.execute("BEGIN IMMEDIATE")
                    try:
                        self.apply_record(event, commit=False)
                        self.store._db.execute(
                            "INSERT INTO projection_offsets(projection_name,last_seq) VALUES(?,?) "
                            "ON CONFLICT(projection_name) DO UPDATE SET last_seq=excluded.last_seq",
                            (self.projection_name, event.seq))
                        self.store._db.commit()
                    except Exception:
                        self.store._db.rollback()
                        raise
                cursor = event.seq
                applied += 1
            if len(batch) < batch_size:
                break
        return applied

    def rebuild(self, batch_size: int = 500) -> None:
        with self.store._lock:
            with self.store._db:
                self.store._db.execute("DELETE FROM graph_edges WHERE graph_kind=?", (self.graph_kind,))
                self.store._db.execute("DELETE FROM graph_nodes WHERE graph_kind=?", (self.graph_kind,))
                self.store._db.execute("DELETE FROM projection_offsets WHERE projection_name=?", (self.projection_name,))
            self.project_pending(batch_size=batch_size)

    def export_state(self) -> dict[str, Any]:
        with self.store._lock:
            nodes = [dict(row) for row in self.store._db.execute(
                "SELECT * FROM graph_nodes WHERE graph_kind=? ORDER BY node_id", (self.graph_kind,)).fetchall()]
            edges = [dict(row) for row in self.store._db.execute(
                "SELECT * FROM graph_edges WHERE graph_kind=? ORDER BY source_id,target_id,relation", (self.graph_kind,)).fetchall()]
        return {"graph_kind": self.graph_kind, "nodes": nodes, "edges": edges}

    def load_state(self, state: dict[str, Any], *, commit: bool = True) -> None:
        if state.get("graph_kind") != self.graph_kind:
            raise ValueError("snapshot graph kind does not match projection")
        nodes, edges = state.get("nodes"), state.get("edges")
        if not isinstance(nodes, list) or not isinstance(edges, list):
            raise ValueError("invalid graph snapshot")
        node_ids = [node.get("node_id") for node in nodes]
        if None in node_ids or len(set(node_ids)) != len(node_ids):
            raise ValueError("snapshot contains missing or duplicate node IDs")
        node_id_set = set(node_ids)
        for node in nodes:
            if node.get("graph_kind") != self.graph_kind:
                raise ValueError("snapshot contains a node from another graph")
            self._assert_node_id_available(node["node_id"])
        for edge in edges:
            if edge.get("graph_kind") != self.graph_kind:
                raise ValueError("snapshot contains an edge from another graph")
            if edge.get("source_id") not in node_id_set or edge.get("target_id") not in node_id_set:
                raise ValueError("snapshot edge references a missing node")
        write_ctx = self.store._db if commit else contextlib.nullcontext()
        with self.store._lock:
            with write_ctx:
                self.store._db.execute("DELETE FROM graph_edges WHERE graph_kind=?", (self.graph_kind,))
                self.store._db.execute("DELETE FROM graph_nodes WHERE graph_kind=?", (self.graph_kind,))
                for node in nodes:
                    self.store._db.execute(
                        "INSERT INTO graph_nodes(node_id,node_type,label,attributes_json,source_revision,stale,updated_at,graph_kind) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        (node["node_id"], node["node_type"], node["label"], node["attributes_json"],
                         node.get("source_revision"), node["stale"], node["updated_at"], self.graph_kind))
                for edge in edges:
                    self.store._db.execute(
                        "INSERT INTO graph_edges(source_id,target_id,relation,attributes_json,graph_kind) VALUES(?,?,?,?,?)",
                        (edge["source_id"], edge["target_id"], edge["relation"], edge["attributes_json"], self.graph_kind))

    def upsert_node(self, node_id: str, node_type: str, label: str,
                    attributes: dict[str, Any] | None = None, source_revision: str | None = None) -> GraphNode:
        if not node_id or not node_type:
            raise ValueError("node_id and node_type are required")
        self._assert_node_id_available(node_id)
        payload = {"graph_kind": self.graph_kind, "node_id": node_id, "node_type": node_type, "label": label,
                   "attributes": attributes or {}, "source_revision": source_revision}
        event = self.store.append("graph.node.upserted", payload)
        self.apply_record(event)
        return self.get_node(node_id)  # type: ignore[return-value]

    def get_node(self, node_id: str) -> GraphNode | None:
        with self.store._lock:
            row = self.store._db.execute(
                "SELECT * FROM graph_nodes WHERE node_id=? AND graph_kind=?", (node_id, self.graph_kind)).fetchone()
        if row is None:
            return None
        return GraphNode(row["node_id"], row["node_type"], row["label"], json.loads(row["attributes_json"]),
                         row["source_revision"], bool(row["stale"]), row["graph_kind"])

    def list_nodes(self, node_type: str | None = None) -> list[GraphNode]:
        with self.store._lock:
            if node_type is None:
                rows = self.store._db.execute(
                    "SELECT * FROM graph_nodes WHERE graph_kind=? ORDER BY node_id", (self.graph_kind,)).fetchall()
            else:
                rows = self.store._db.execute(
                    "SELECT * FROM graph_nodes WHERE graph_kind=? AND node_type=? ORDER BY node_id",
                    (self.graph_kind, node_type)).fetchall()
        return [GraphNode(row["node_id"], row["node_type"], row["label"], json.loads(row["attributes_json"]),
                          row["source_revision"], bool(row["stale"]), row["graph_kind"]) for row in rows]

    def add_edge(self, source_id: str, target_id: str, relation: str,
                 attributes: dict[str, Any] | None = None) -> GraphEdge:
        if self.get_node(source_id) is None or self.get_node(target_id) is None:
            raise ValueError("both edge endpoints must exist in the same graph projection")
        payload = {"graph_kind": self.graph_kind, "source_id": source_id, "target_id": target_id,
                   "relation": relation, "attributes": attributes or {}}
        event = self.store.append("graph.edge.upserted", payload)
        self.apply_record(event)
        return GraphEdge(source_id, target_id, relation, attributes or {}, self.graph_kind)

    def delete_node(self, node_id: str) -> bool:
        if self.get_node(node_id) is None:
            return False
        event = self.store.append("graph.node.deleted", {"graph_kind": self.graph_kind, "node_id": node_id})
        self.apply_record(event)
        return True

    def mark_revision_stale(self, source_id: str, current_revision: str) -> int:
        before = self.get_node(source_id)
        if before is None or before.source_revision is None or before.source_revision == current_revision:
            return 0
        payload = {"graph_kind": self.graph_kind, "node_id": source_id, "current_revision": current_revision}
        event = self.store.append("graph.node.stale_marked", payload)
        self.apply_record(event)
        after = self.get_node(source_id)
        return int(after is not None and after.stale and not before.stale)

    def distance_map(self, start_ids: list[str] | tuple[str, ...], max_depth: int = 2) -> dict[str, int]:
        """Return shortest undirected edge distance from any seed, bounded by max_depth."""
        if max_depth < 0:
            raise ValueError("max_depth must be non-negative")
        distances: dict[str, int] = {}
        queue: deque[str] = deque()
        for node_id in start_ids:
            if self.get_node(node_id) is not None and node_id not in distances:
                distances[node_id] = 0
                queue.append(node_id)
        while queue:
            current = queue.popleft()
            depth = distances[current]
            if depth >= max_depth:
                continue
            with self.store._lock:
                rows = self.store._db.execute(
                    "SELECT source_id,target_id FROM graph_edges WHERE graph_kind=? AND (source_id=? OR target_id=?)",
                    (self.graph_kind, current, current)).fetchall()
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


class _TypedGraph(GraphProjection):
    allowed_node_types: frozenset[str] = frozenset()

    def upsert_node(self, node_id: str, node_type: str, label: str,
                    attributes: dict[str, Any] | None = None, source_revision: str | None = None) -> GraphNode:
        if node_type not in self.allowed_node_types:
            raise ValueError(f"{node_type!r} is not valid in the {self.graph_kind} graph")
        return super().upsert_node(node_id, node_type, label, attributes, source_revision)


class SurfaceGraph(_TypedGraph):
    allowed_node_types = frozenset({"repository", "host", "service", "route", "endpoint", "parameter",
                                    "identity", "auth_context", "technology"})

    def __init__(self, store: EventStore):
        super().__init__(store, "surface")


class EvidenceGraph(_TypedGraph):
    allowed_node_types = frozenset({"observation", "hypothesis", "evidence", "finding", "validation", "report"})

    def __init__(self, store: EventStore):
        super().__init__(store, "evidence")


class CoverageGraph(_TypedGraph):
    allowed_node_types = frozenset({"objective", "surface", "bug_class", "actor", "coverage", "intent"})

    def __init__(self, store: EventStore):
        super().__init__(store, "coverage")
