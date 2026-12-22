from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .graph import GraphProjection
from .store import EventStore, GENESIS


class SnapshotVerificationError(ValueError):
    pass


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class SnapshotManager:
    """Immutable, hash-verified snapshots anchored to an event-log position."""

    def __init__(self, store: EventStore):
        self.store = store

    def create(self, projection_name: str, payload: dict[str, Any], *, through_seq: int | None = None) -> str:
        if not projection_name:
            raise ValueError("projection_name is required")
        if through_seq is None:
            seq, event_hash = self.store.latest_event_position()
        elif through_seq == 0:
            seq, event_hash = 0, GENESIS
        else:
            event = self.store.get_event(through_seq)
            if event is None:
                raise ValueError("snapshot sequence does not exist")
            seq, event_hash = event.seq, event.event_hash
        payload_json = _canonical(payload)
        snapshot_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        material = "\n".join((snapshot_id, projection_name, str(seq), event_hash, payload_json, created_at))
        snapshot_hash = hashlib.sha256(material.encode()).hexdigest()
        with self.store._lock:
            with self.store._db:
                self.store._db.execute(
                    "INSERT INTO state_snapshots(snapshot_id,projection_name,last_seq,last_event_hash,payload_json,snapshot_hash,created_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (snapshot_id, projection_name, seq, event_hash, payload_json, snapshot_hash, created_at))
        return snapshot_id

    def create_graph_snapshot(self, graph: GraphProjection) -> str:
        with self.store._lock:
            graph.project_pending()
            return self.create(graph.projection_name, graph.export_state(), through_seq=graph.last_projected_seq)

    def verify(self, snapshot_id: str) -> bool:
        with self.store._lock:
            row = self.store._db.execute(
                "SELECT * FROM state_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
        if row is None:
            return False
        material = "\n".join((row["snapshot_id"], row["projection_name"], str(row["last_seq"]),
                               row["last_event_hash"], row["payload_json"], row["created_at"]))
        expected = hashlib.sha256(material.encode()).hexdigest()
        if expected != row["snapshot_hash"]:
            return False
        valid, _ = self.store.verify_chain(up_to_seq=int(row["last_seq"]))
        if not valid:
            return False
        if int(row["last_seq"]) == 0:
            return row["last_event_hash"] == GENESIS
        event = self.store.get_event(int(row["last_seq"]))
        return event is not None and event.event_hash == row["last_event_hash"]

    def load(self, snapshot_id: str) -> dict[str, Any]:
        if not self.verify(snapshot_id):
            raise SnapshotVerificationError(f"snapshot {snapshot_id} failed integrity verification")
        with self.store._lock:
            row = self.store._db.execute(
                "SELECT payload_json FROM state_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
        return json.loads(row["payload_json"])

    def restore_graph(self, graph: GraphProjection, snapshot_id: str) -> int:
        with self.store._lock:
            row = self.store._db.execute(
                "SELECT projection_name,last_seq FROM state_snapshots WHERE snapshot_id=?", (snapshot_id,)).fetchone()
            if row is None or row["projection_name"] != graph.projection_name:
                raise SnapshotVerificationError("snapshot does not belong to this graph projection")
            state = self.load(snapshot_id)
            self.store._db.execute("BEGIN IMMEDIATE")
            try:
                graph.load_state(state, commit=False)
                self.store._db.execute(
                    "INSERT INTO projection_offsets(projection_name,last_seq) VALUES(?,?) "
                    "ON CONFLICT(projection_name) DO UPDATE SET last_seq=excluded.last_seq",
                    (graph.projection_name, int(row["last_seq"])))
                self.store._db.commit()
            except Exception:
                self.store._db.rollback()
                raise
            return graph.project_pending()
