from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import EventRecord

GENESIS = "0" * 64


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventStore:
    """Append-only event log and content-addressed evidence store."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA busy_timeout=5000")
        self._init_schema()

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        names = {row["name"] for row in self._db.execute(f"PRAGMA table_info({table})")}
        if column not in names:
            self._db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def _init_schema(self) -> None:
        with self._db:
            self._db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                );
                CREATE TABLE IF NOT EXISTS evidence_blobs (
                    sha256 TEXT PRIMARY KEY,
                    media_type TEXT NOT NULL,
                    byte_length INTEGER NOT NULL,
                    content BLOB NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS graph_nodes (
                    node_id TEXT PRIMARY KEY,
                    node_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    attributes_json TEXT NOT NULL,
                    source_revision TEXT,
                    stale INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    graph_kind TEXT NOT NULL DEFAULT 'generic'
                );
                CREATE TABLE IF NOT EXISTS graph_edges (
                    source_id TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    attributes_json TEXT NOT NULL,
                    graph_kind TEXT NOT NULL DEFAULT 'generic',
                    PRIMARY KEY (source_id, target_id, relation),
                    FOREIGN KEY (source_id) REFERENCES graph_nodes(node_id),
                    FOREIGN KEY (target_id) REFERENCES graph_nodes(node_id)
                );
                CREATE TABLE IF NOT EXISTS projection_offsets (
                    projection_name TEXT PRIMARY KEY,
                    last_seq INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_type_seq ON events(event_type, seq);
                CREATE INDEX IF NOT EXISTS idx_graph_edges_target ON graph_edges(target_id);
                CREATE INDEX IF NOT EXISTS idx_graph_nodes_kind_type ON graph_nodes(graph_kind, node_type);
                CREATE INDEX IF NOT EXISTS idx_graph_edges_kind ON graph_edges(graph_kind);
                CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
                    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
                    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence_blobs
                    BEGIN SELECT RAISE(ABORT, 'evidence blobs are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence_blobs
                    BEGIN SELECT RAISE(ABORT, 'evidence blobs are immutable'); END;
            """)
            # Upgrade databases created by LASR 0.1/0.2 without changing their data.
            self._ensure_column("graph_nodes", "graph_kind", "TEXT NOT NULL DEFAULT 'generic'")
            self._ensure_column("graph_edges", "graph_kind", "TEXT NOT NULL DEFAULT 'generic'")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_graph_nodes_kind_type ON graph_nodes(graph_kind, node_type)")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_graph_edges_kind ON graph_edges(graph_kind)")

    def append(self, event_type: str, payload: dict[str, Any]) -> EventRecord:
        if not event_type or not isinstance(payload, dict):
            raise ValueError("event_type and object payload are required")
        event_id, created_at = str(uuid.uuid4()), _utc_now()
        payload_json = _canonical(payload)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
                previous_hash = row["event_hash"] if row else GENESIS
                material = "\n".join((previous_hash, event_id, event_type, created_at, payload_json))
                event_hash = hashlib.sha256(material.encode()).hexdigest()
                cursor = self._db.execute(
                    "INSERT INTO events(event_id,event_type,created_at,payload_json,previous_hash,event_hash) VALUES(?,?,?,?,?,?)",
                    (event_id, event_type, created_at, payload_json, previous_hash, event_hash))
                seq = int(cursor.lastrowid)
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return EventRecord(seq, event_id, event_type, created_at, payload, previous_hash, event_hash)

    def list_events(self, after_seq: int = 0, limit: int = 1000) -> list[EventRecord]:
        if after_seq < 0 or limit < 1:
            raise ValueError("after_seq must be >= 0 and limit must be >= 1")
        rows = self._db.execute("SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?", (after_seq, limit)).fetchall()
        return [EventRecord(int(r["seq"]), r["event_id"], r["event_type"], r["created_at"],
                            json.loads(r["payload_json"]), r["previous_hash"], r["event_hash"]) for r in rows]

    def verify_chain(self) -> tuple[bool, int | None]:
        previous = GENESIS
        for row in self._db.execute("SELECT * FROM events ORDER BY seq").fetchall():
            material = "\n".join((previous, row["event_id"], row["event_type"], row["created_at"], row["payload_json"]))
            expected = hashlib.sha256(material.encode()).hexdigest()
            if row["previous_hash"] != previous or row["event_hash"] != expected:
                return False, int(row["seq"])
            previous = row["event_hash"]
        return True, None

    def put_evidence(self, content: bytes, media_type: str = "application/octet-stream") -> str:
        digest = hashlib.sha256(content).hexdigest()
        with self._db:
            cursor = self._db.execute(
                "INSERT OR IGNORE INTO evidence_blobs(sha256,media_type,byte_length,content,created_at) VALUES(?,?,?,?,?)",
                (digest, media_type, len(content), sqlite3.Binary(content), _utc_now()))
        if cursor.rowcount:
            self.append("evidence.stored", {"sha256": digest, "media_type": media_type, "byte_length": len(content)})
        return digest

    def get_evidence(self, digest: str) -> bytes | None:
        row = self._db.execute("SELECT content FROM evidence_blobs WHERE sha256=?", (digest,)).fetchone()
        return bytes(row["content"]) if row else None

    def close(self) -> None:
        self._db.close()
