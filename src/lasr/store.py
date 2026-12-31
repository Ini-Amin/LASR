from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .evidence_crypto import (EvidenceDecryptionError, SALT_BYTES,
                              decrypt_event_payload, decrypt_evidence,
                              derive_master_key, encrypt_event_payload,
                              encrypt_evidence, evidence_aad)
from .migrations import Migration, MigrationRunner, MigrationError
from .models import EventRecord
from .secret_hygiene import (redact_secrets, redact_value,
                             redaction_values)

GENESIS = "0" * 64
SCHEMA_VERSION = 5

STORE_BASE_MIGRATION = Migration(1, "base_schema", """
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE,
                    idempotency_key TEXT
                );
                CREATE TABLE IF NOT EXISTS evidence_blobs (
                    sha256 TEXT PRIMARY KEY,
                    media_type TEXT NOT NULL,
                    byte_length INTEGER NOT NULL,
                    content BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    encrypted INTEGER NOT NULL DEFAULT 0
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
                CREATE TABLE IF NOT EXISTS state_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    projection_name TEXT NOT NULL,
                    last_seq INTEGER NOT NULL,
                    last_event_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    snapshot_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS usage_ledger (
                    event_id TEXT PRIMARY KEY,
                    objective_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    input_tokens INTEGER NOT NULL,
                    output_tokens INTEGER NOT NULL,
                    cached_input_tokens INTEGER NOT NULL,
                    cost_usd REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS usage_budgets (
                    scope_type TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    max_cost_usd REAL,
                    max_input_tokens INTEGER,
                    max_output_tokens INTEGER,
                    PRIMARY KEY(scope_type, scope_id)
                );
                CREATE TABLE IF NOT EXISTS budget_reservations (
                    reservation_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE,
                    objective_id TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    estimated_cost_usd REAL NOT NULL,
                    estimated_input_tokens INTEGER NOT NULL,
                    estimated_output_tokens INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_type_seq ON events(event_type, seq);
                CREATE INDEX IF NOT EXISTS idx_graph_edges_target ON graph_edges(target_id);
                CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
                    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
                    BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence_blobs
                    BEGIN SELECT RAISE(ABORT, 'evidence blobs are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence_blobs
                    BEGIN SELECT RAISE(ABORT, 'evidence blobs are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS snapshots_no_update BEFORE UPDATE ON state_snapshots
                    BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS snapshots_no_delete BEFORE DELETE ON state_snapshots
                    BEGIN SELECT RAISE(ABORT, 'snapshots are immutable'); END;
            """)

STORE_PROVENANCE_MIGRATION = Migration(2, "evidence_provenance", """
                CREATE TABLE IF NOT EXISTS evidence_provenance (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sha256 TEXT NOT NULL,
                    run_id TEXT NOT NULL DEFAULT '',
                    tool TEXT NOT NULL DEFAULT '',
                    tool_call_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_provenance_sha
                    ON evidence_provenance(sha256);
            """)

STORE_PAYLOAD_ENCRYPTION_MIGRATION = Migration(3, "event_payload_encryption", """
                ALTER TABLE events
                    ADD COLUMN payload_encrypted INTEGER NOT NULL DEFAULT 0;
            """)

STORE_CRYPTO_META_MIGRATION = Migration(4, "store_crypto_meta", """
                CREATE TABLE IF NOT EXISTS store_crypto_meta (
                    key TEXT PRIMARY KEY,
                    value BLOB NOT NULL
                );
            """)

STORE_MIGRATIONS = (STORE_BASE_MIGRATION, STORE_PROVENANCE_MIGRATION,
                    STORE_PAYLOAD_ENCRYPTION_MIGRATION,
                    STORE_CRYPTO_META_MIGRATION)



class IdempotencyConflict(ValueError):
    """An idempotency key was reused for a different event payload."""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _event_hash_material(previous_hash: str, event_id: str, event_type: str,
                         created_at: str, payload_json: str, idempotency_key: str | None) -> str:
    parts = [previous_hash, event_id, event_type, created_at, payload_json]
    if idempotency_key is not None:
        parts.append(idempotency_key)
    return "\n".join(parts)


def select_run_id(events: list[Any], run_id: str | None = None) -> str:
    """Pick the requested run id, else the latest hunt run in the ledger."""
    if run_id:
        return run_id
    for event in reversed(events):
        payload = event.payload or {}
        if event.event_type == "hunt.started" and payload.get("run_id"):
            return str(payload["run_id"])
    for event in reversed(events):
        payload = event.payload or {}
        if payload.get("run_id"):
            return str(payload["run_id"])
    return ""


class EventStore:
    """Append-only event log and content-addressed evidence store."""

    def __init__(self, path: str | Path, *,
                 evidence_key: str | bytes | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if evidence_key is None:
            env_key = os.environ.get("LASR_EVIDENCE_KEY", "")
            evidence_key = env_key if env_key.strip() else None
        elif isinstance(evidence_key, str) and not evidence_key.strip():
            if os.environ.get("LASR_EVIDENCE_KEY", "").strip():
                raise ValueError(
                    "whitespace evidence_key cannot override LASR_EVIDENCE_KEY")
            evidence_key = None
        self._evidence_key: bytes | None = (
            evidence_key.encode("utf-8")
            if isinstance(evidence_key, str) else evidence_key)
        if self._evidence_key == b"":
            self._evidence_key = None
        self._master_key: bytes | None = None
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA busy_timeout=10000")
        for attempt in range(20):
            try:
                self._db.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or attempt == 19:
                    raise
                time.sleep(0.05 * (attempt + 1))
        self._db.execute("PRAGMA foreign_keys=ON")
        self._init_schema()
        self._key_rejected = False
        if self._evidence_key is None:
            keyed = self._db.execute(
                "SELECT 1 FROM store_crypto_meta "
                "WHERE key IN ('key_canary','scrypt_salt') LIMIT 1"
            ).fetchone() or self._db.execute(
                "SELECT 1 FROM events WHERE payload_encrypted=1 LIMIT 1"
            ).fetchone()
            if keyed is not None:
                # Reads of legacy rows remain possible; writes are refused so
                # plaintext is never silently added to an encrypted store.
                self._key_rejected = True
        if self._evidence_key is not None:
            self._master_key = self._load_or_create_master_key()
            self._verify_or_store_key_canary()
            for candidate in (self.path, Path(str(self.path) + "-wal"),
                              Path(str(self.path) + "-shm")):
                if candidate.exists():
                    try:
                        candidate.chmod(0o600)
                    except OSError:
                        pass

    def _key_canary(self) -> str:
        return hmac.new(self._master_key or b"",
                        b"lasr-store-key-canary-v1",
                        hashlib.sha256).hexdigest()

    def _verify_or_store_key_canary(self) -> None:
        """Reject a wrong evidence key before any ciphertext is written.

        Older stores without a canary are verified by decrypting the most
        recent encrypted row; the canary is then persisted.
        """
        expected = self._key_canary()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT value FROM store_crypto_meta WHERE key='key_canary'"
                ).fetchone()
                if row is not None:
                    stored = bytes(row["value"]).decode("utf-8", "replace")
                    if not hmac.compare_digest(stored, expected):
                        self._key_rejected = True
                    self._db.commit()
                    return
                ev = self._db.execute(
                    "SELECT * FROM events WHERE payload_encrypted=1 "
                    "ORDER BY seq DESC LIMIT 1").fetchone()
                if ev is not None:
                    try:
                        self._decode_event_row(ev)
                    except Exception:
                        self._db.rollback()
                        self._key_rejected = True
                        return
                blob = self._db.execute(
                    "SELECT sha256, media_type, content FROM evidence_blobs "
                    "WHERE encrypted=1 ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
                if blob is not None:
                    try:
                        decrypt_evidence(
                            bytes(blob["content"]), self._evidence_key or b"",
                            aad=evidence_aad(str(blob["sha256"]),
                                             str(blob["media_type"])))
                    except Exception:
                        self._db.rollback()
                        self._key_rejected = True
                        return
                self._db.execute(
                    "INSERT OR IGNORE INTO store_crypto_meta(key, value) "
                    "VALUES('key_canary', ?)",
                    (expected.encode("utf-8"),))
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise

    def _load_or_create_master_key(self) -> bytes:
        assert self._evidence_key is not None
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute(
                    "SELECT value FROM store_crypto_meta WHERE key='scrypt_salt'"
                ).fetchone()
                if row is not None and len(bytes(row["value"])) >= SALT_BYTES:
                    salt = bytes(row["value"])
                else:
                    salt = os.urandom(SALT_BYTES)
                    self._db.execute(
                        "INSERT OR IGNORE INTO store_crypto_meta(key, value) "
                        "VALUES('scrypt_salt', ?)",
                        (sqlite3.Binary(salt),))
                    row = self._db.execute(
                        "SELECT value FROM store_crypto_meta WHERE key='scrypt_salt'"
                    ).fetchone()
                    salt = bytes(row["value"]) if row is not None else salt
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return derive_master_key(self._evidence_key, salt)

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        names = {row["name"] for row in self._db.execute(f"PRAGMA table_info({table})")}
        if column not in names:
            self._db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def _init_schema(self) -> None:
        runner = MigrationRunner(self._db)
        try:
            runner.apply([STORE_BASE_MIGRATION])
            with self._db:
                # Upgrade databases created by earlier LASR prototypes.
                self._ensure_column("events", "idempotency_key", "TEXT")
                self._ensure_column("evidence_blobs", "encrypted",
                                    "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column("graph_nodes", "graph_kind",
                                    "TEXT NOT NULL DEFAULT 'generic'")
                self._ensure_column("graph_edges", "graph_kind",
                                    "TEXT NOT NULL DEFAULT 'generic'")
                self._db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_events_idempotency_key ON events(idempotency_key) WHERE idempotency_key IS NOT NULL")
                self._db.execute("CREATE INDEX IF NOT EXISTS idx_graph_nodes_kind_type ON graph_nodes(graph_kind, node_type)")
                self._db.execute("CREATE INDEX IF NOT EXISTS idx_graph_edges_kind ON graph_edges(graph_kind)")
                self._db.execute("CREATE INDEX IF NOT EXISTS idx_usage_objective ON usage_ledger(objective_id, created_at)")
                self._db.execute("CREATE INDEX IF NOT EXISTS idx_usage_provider ON usage_ledger(provider, created_at)")
                self._db.execute("CREATE INDEX IF NOT EXISTS idx_reservations_status_expiry ON budget_reservations(status, expires_at)")
            runner.apply([STORE_PROVENANCE_MIGRATION,
                          STORE_PAYLOAD_ENCRYPTION_MIGRATION,
                          STORE_CRYPTO_META_MIGRATION])
            with self._db:
                version = int(self._db.execute("PRAGMA user_version").fetchone()[0])
                if version < SCHEMA_VERSION:
                    self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except MigrationError as exc:
            raise RuntimeError(f"event store migration failed: {exc}") from exc

    def _assert_key_usable(self) -> None:
        if self._key_rejected:
            raise EvidenceDecryptionError(
                "evidence key does not match this encrypted store")

    def _prepare_append_locked(self, event_type: str, payload: dict[str, Any],
                               idempotency_key: str | None = None) -> EventRecord:
        """Insert one event while the caller holds the lock and a transaction."""
        self._assert_key_usable()
        payload = redact_value(payload)
        payload_json = _canonical(payload)
        try:
            payload_bytes = payload_json.encode("utf-8")
        except UnicodeEncodeError:
            # Lone surrogates from untrusted JSON must not abort ingestion.
            payload_json = payload_json.encode(
                "utf-8", "replace").decode("utf-8")
            payload_bytes = payload_json.encode("utf-8")
        if len(payload_bytes) > 4 * 1024 * 1024:
            raise ValueError("event payload exceeds 4 MiB limit")
        if idempotency_key is not None:
            existing = self._db.execute(
                "SELECT * FROM events WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if existing is not None:
                if existing["event_type"] != event_type:
                    raise IdempotencyConflict("idempotency key was already used with a different event")
                existing_payload = self._decode_event_row(existing)
                if _canonical(existing_payload) != payload_json:
                    raise IdempotencyConflict("idempotency key was already used with a different event")
                return EventRecord(int(existing["seq"]), existing["event_id"], existing["event_type"],
                                   existing["created_at"], existing_payload,
                                   existing["previous_hash"], existing["event_hash"], existing["idempotency_key"])
        event_id, created_at = str(uuid.uuid4()), _utc_now()
        stored_payload = payload_json
        payload_encrypted = 0
        if self._evidence_key is not None:
            stored_payload = encrypt_event_payload(
                payload_json, self._evidence_key,
                event_id=event_id, event_type=event_type,
                created_at=created_at, master_key=self._master_key)
            payload_encrypted = 1
        row = self._db.execute("SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        previous_hash = row["event_hash"] if row else GENESIS
        material = _event_hash_material(previous_hash, event_id, event_type, created_at, stored_payload, idempotency_key)
        event_hash = hashlib.sha256(material.encode()).hexdigest()
        cursor = self._db.execute(
            "INSERT INTO events(event_id,event_type,created_at,payload_json,previous_hash,event_hash,idempotency_key,payload_encrypted) VALUES(?,?,?,?,?,?,?,?)",
            (event_id, event_type, created_at, stored_payload, previous_hash, event_hash, idempotency_key, payload_encrypted))
        seq = int(cursor.lastrowid or 0)
        return EventRecord(seq, event_id, event_type, created_at, payload, previous_hash, event_hash, idempotency_key)

    def append(self, event_type: str, payload: dict[str, Any],
               idempotency_key: str | None = None) -> EventRecord:
        if not event_type or not isinstance(payload, dict):
            raise ValueError("event_type and object payload are required")
        if idempotency_key is not None and (not idempotency_key.strip() or len(idempotency_key) > 256):
            raise ValueError("idempotency_key must be non-empty and at most 256 characters")
        with self._lock:
            self._assert_key_usable()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                record = self._prepare_append_locked(event_type, payload, idempotency_key)
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return record

    def list_events(self, after_seq: int = 0, limit: int = 1000) -> list[EventRecord]:
        if after_seq < 0 or limit < 1:
            raise ValueError("after_seq must be >= 0 and limit must be >= 1")
        with self._lock:
            rows = self._db.execute("SELECT * FROM events WHERE seq > ? ORDER BY seq LIMIT ?", (after_seq, limit)).fetchall()
        return [self._row_to_event(r) for r in rows]

    def max_seq(self) -> int:
        """Return the highest recorded event sequence (0 when empty)."""
        with self._lock:
            row = self._db.execute("SELECT MAX(seq) FROM events").fetchone()
        return int(row[0] or 0) if row is not None else 0

    def _decode_event_row(self, row: sqlite3.Row) -> dict[str, Any]:
        keys = row.keys()
        encrypted = bool(int(row["payload_encrypted"])) if "payload_encrypted" in keys else False
        raw = row["payload_json"]
        if encrypted:
            if self._evidence_key is None:
                raise EvidenceDecryptionError(
                    "encrypted event payload requires LASR_EVIDENCE_KEY or "
                    "an EventStore evidence_key")
            raw = decrypt_event_payload(
                raw, self._evidence_key,
                event_id=str(row["event_id"]), event_type=str(row["event_type"]),
                created_at=str(row["created_at"]),
                master_key=self._master_key)
        return json.loads(raw)

    def decode_event_row(self, row: sqlite3.Row) -> dict[str, Any]:
        """Decode one raw events row, decrypting when the row is encrypted."""
        return self._decode_event_row(row)

    def _row_to_event(self, row: sqlite3.Row) -> EventRecord:
        return EventRecord(int(row["seq"]), row["event_id"], row["event_type"], row["created_at"],
                           self._decode_event_row(row), row["previous_hash"], row["event_hash"],
                           row["idempotency_key"])

    def events_by_type(self, event_type: str | Iterable[str]) -> list[EventRecord]:
        """Return matching events in sequence order while holding the store lock."""
        if isinstance(event_type, str):
            types: tuple[str, ...] = (event_type,)
        else:
            types = tuple(str(item) for item in event_type)
        if not types:
            return []
        placeholders = ",".join("?" for _ in types)
        with self._lock:
            rows = self._db.execute(
                f"SELECT * FROM events WHERE event_type IN ({placeholders}) ORDER BY seq",
                types).fetchall()
        return [self._row_to_event(row) for row in rows]

    def get_event(self, seq: int) -> EventRecord | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM events WHERE seq=?", (seq,)).fetchone()
        if row is None:
            return None
        return self._row_to_event(row)

    def latest_event_position(self) -> tuple[int, str]:
        with self._lock:
            row = self._db.execute("SELECT seq,event_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return (int(row["seq"]), row["event_hash"]) if row else (0, GENESIS)

    def verify_chain(self, up_to_seq: int | None = None) -> tuple[bool, int | None]:
        previous = GENESIS
        query = "SELECT * FROM events ORDER BY seq" if up_to_seq is None else "SELECT * FROM events WHERE seq <= ? ORDER BY seq"
        with self._lock:
            rows = self._db.execute(query).fetchall() if up_to_seq is None else self._db.execute(query, (up_to_seq,)).fetchall()
        for row in rows:
            material = _event_hash_material(previous, row["event_id"], row["event_type"], row["created_at"],
                                            row["payload_json"], row["idempotency_key"])
            expected = hashlib.sha256(material.encode()).hexdigest()
            if row["previous_hash"] != previous or row["event_hash"] != expected:
                return False, int(row["seq"])
            previous = row["event_hash"]
        if up_to_seq is not None and rows and int(rows[-1]["seq"]) != up_to_seq:
            return False, up_to_seq
        if up_to_seq is not None and up_to_seq > 0 and not rows:
            return False, up_to_seq
        return True, None

    def put_evidence(self, content: bytes, media_type: str = "application/octet-stream",
                     *, run_id: str = "", tool: str = "",
                     tool_call_id: str = "") -> str:
        for value in redaction_values():
            raw = value.encode("utf-8")
            if raw and raw in content:
                content = content.replace(raw, b"[REDACTED]")
        digest = hashlib.sha256(content).hexdigest()
        media_type = redact_secrets(str(media_type or "application/octet-stream"))
        provenance = {
            "run_id": redact_secrets(str(run_id or "")),
            "tool": redact_secrets(str(tool or "")),
            "tool_call_id": redact_secrets(str(tool_call_id or "")),
        }
        with self._lock:  # parallel workers share one connection
            self._assert_key_usable()
            encrypted = self._evidence_key is not None
            stored = (encrypt_evidence(
                content, self._evidence_key,
                aad=evidence_aad(digest, media_type))
                if encrypted and self._evidence_key is not None else content)
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._db.execute(
                    "INSERT OR IGNORE INTO evidence_blobs(sha256,media_type,byte_length,content,created_at,encrypted) VALUES(?,?,?,?,?,?)",
                    (digest, media_type, len(content), sqlite3.Binary(stored),
                     _utc_now(), int(encrypted)))
                self._db.execute(
                    "INSERT INTO evidence_provenance(sha256,run_id,tool,tool_call_id,created_at) VALUES(?,?,?,?,?)",
                    (digest, provenance["run_id"], provenance["tool"],
                     provenance["tool_call_id"], _utc_now()))
                if cursor.rowcount:
                    self._prepare_append_locked(
                        "evidence.stored",
                        {"sha256": digest, "media_type": media_type,
                         "byte_length": len(content), **provenance})
                self._db.commit()
            except Exception:
                self._db.rollback()
                raise
        return digest

    def evidence_provenance(self, digest: str) -> list[dict[str, str]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT run_id, tool, tool_call_id FROM evidence_provenance "
                "WHERE sha256=? ORDER BY id", (digest,)).fetchall()
        return [{"run_id": row["run_id"], "tool": row["tool"],
                 "tool_call_id": row["tool_call_id"]} for row in rows]

    def get_evidence_with_media_type(
            self, digest: str) -> tuple[bytes, str] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT content, media_type, encrypted FROM evidence_blobs "
                "WHERE sha256=?", (digest,)).fetchone()
        if not row:
            return None
        media_type = str(row["media_type"])
        content = bytes(row["content"])
        if int(row["encrypted"]):
            if self._evidence_key is None:
                raise EvidenceDecryptionError(
                    "encrypted evidence requires LASR_EVIDENCE_KEY or "
                    "an EventStore evidence_key")
            self._assert_key_usable()
            content = decrypt_evidence(
                content, self._evidence_key,
                aad=evidence_aad(digest, media_type))
        elif hashlib.sha256(content).hexdigest() != digest:
            raise EvidenceDecryptionError("evidence blob digest mismatch")
        return content, media_type

    def get_evidence(self, digest: str) -> bytes | None:
        record = self.get_evidence_with_media_type(digest)
        return record[0] if record is not None else None

    def close(self) -> None:
        self._db.close()


def _slim_browser_network_records(records: Any) -> tuple[list[dict[str, Any]], bool]:
    if not isinstance(records, list):
        return [], False
    slimmed: list[dict[str, Any]] = []
    changed = False
    keep_keys = ("kind", "method", "request_method", "url", "status", "content_type")
    for rec in records:
        if not isinstance(rec, dict):
            continue
        compact = {k: rec[k] for k in keep_keys if rec.get(k) is not None}
        if len(compact) < len(rec):
            changed = True
        slimmed.append(compact)
    return slimmed, changed


def compact_store_noise(
    db_path: str | Path,
    *,
    dry_run: bool = False,
    evidence_key: bytes | str | None = None,
) -> dict[str, Any]:
    """Safely compact duplicate passive canary events and bloated inline browser.network payloads.

    Preserves 100% of evidence_blobs, provenance, findings, intents, leases,
    and active blocking/auth signals, then rebuilds a verified append-only
    hash chain in a temporary SQLite DB before atomically replacing db_path.
    """
    from urllib.parse import urlsplit

    src = Path(db_path)
    if not src.is_file():
        raise FileNotFoundError(f"EventStore DB not found: {src}")

    def _total_size(p: Path) -> int:
        total = p.stat().st_size if p.exists() else 0
        for ext in ("-wal", "-shm"):
            side = Path(str(p) + ext)
            if side.exists():
                total += side.stat().st_size
        return total

    before_bytes = _total_size(src)
    src_store = EventStore(src, evidence_key=evidence_key)
    try:
        blob_shas: set[str] = {
            str(r[0])
            for r in src_store._db.execute("SELECT sha256 FROM evidence_blobs").fetchall()
        }
        seen_passive: set[tuple[str, str, str]] = set()
        events_before = 0
        canary_dropped = 0
        browser_network_slimmed = 0
        kept_rows: list[tuple[str, str, str, dict[str, Any], str | None]] = []

        after_seq = 0
        while True:
            batch = src_store._db.execute(
                "SELECT * FROM events WHERE seq > ? ORDER BY seq ASC LIMIT 2000",
                (after_seq,),
            ).fetchall()
            if not batch:
                break
            for row in batch:
                after_seq = int(row["seq"])
                events_before += 1
                etype = str(row["event_type"])
                payload = src_store._decode_event_row(row)
                if etype == "canary.detected":
                    signals = payload.get("signals") or []
                    if isinstance(signals, list) and signals and all(
                        isinstance(s, dict)
                        and str(s.get("signal") or s.get("kind") or "") == "waf_detected"
                        for s in signals
                    ):
                        rid = str(payload.get("run_id") or "")
                        host = (urlsplit(str(payload.get("url") or "")).hostname or "").lower().rstrip(".")
                        vendors = sorted({str(s.get("vendor") or "unknown").lower() for s in signals})
                        all_seen = all((rid, host, v) in seen_passive for v in vendors)
                        if all_seen:
                            canary_dropped += 1
                            continue
                        for v in vendors:
                            seen_passive.add((rid, host, v))
                elif etype == "browser.network":
                    sha = str(payload.get("evidence_sha256") or "")
                    if sha and sha in blob_shas and isinstance(payload.get("records"), list):
                        slimmed, changed = _slim_browser_network_records(payload["records"])
                        if changed:
                            payload = {**payload, "records": slimmed}
                            browser_network_slimmed += 1
                kept_rows.append((
                    str(row["event_id"]),
                    etype,
                    str(row["created_at"]),
                    payload,
                    row["idempotency_key"],
                ))

        if dry_run:
            return {
                "db_path": str(src),
                "dry_run": True,
                "before_bytes": before_bytes,
                "events_before": events_before,
                "events_after": len(kept_rows),
                "canary_dropped": canary_dropped,
                "browser_network_slimmed": browser_network_slimmed,
            }

        tmp_path = src.parent / f".{src.name}.compact.{os.getpid()}.tmp.db"
        for leftover in (tmp_path, Path(str(tmp_path) + "-wal"), Path(str(tmp_path) + "-shm")):
            if leftover.exists():
                leftover.unlink()

        dst_store = EventStore(tmp_path, evidence_key=evidence_key)
        try:
            # Copy auxiliary tables verbatim (preserving blobs, provenance, leases, crypto meta).
            aux_tables = (
                "evidence_blobs",
                "evidence_provenance",
                "graph_nodes",
                "graph_edges",
                "projection_offsets",
                "state_snapshots",
                "usage_ledger",
                "usage_budgets",
                "budget_reservations",
                "store_crypto_meta",
                "mutation_leases",
                "lease_fence",
            )
            dst_db = dst_store._db
            src_db = src_store._db
            existing_src_tables = {
                str(r[0])
                for r in src_db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            existing_dst_tables = {
                str(r[0])
                for r in dst_db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            dst_db.execute("BEGIN IMMEDIATE")
            try:
                for tbl in aux_tables:
                    if tbl not in existing_src_tables or tbl not in existing_dst_tables:
                        continue
                    cols = [
                        str(r[1])
                        for r in src_db.execute(f"PRAGMA table_info({tbl})").fetchall()
                    ]
                    dst_cols = {
                        str(r[1])
                        for r in dst_db.execute(f"PRAGMA table_info({tbl})").fetchall()
                    }
                    shared = [c for c in cols if c in dst_cols]
                    if not shared:
                        continue
                    col_sql = ", ".join(shared)
                    placeholders = ", ".join("?" for _ in shared)
                    dst_db.execute(f"DELETE FROM {tbl}")
                    cur = src_db.execute(f"SELECT {col_sql} FROM {tbl}")
                    while True:
                        chunk = cur.fetchmany(500)
                        if not chunk:
                            break
                        dst_db.executemany(
                            f"INSERT OR IGNORE INTO {tbl}({col_sql}) VALUES({placeholders})",
                            [tuple(r) for r in chunk],
                        )

                # Re-chain kept events preserving event_id, event_type, created_at, idempotency_key.
                previous_hash = GENESIS
                ev_key = dst_store._evidence_key
                master_key = dst_store._master_key
                for event_id, etype, created_at, payload, idem_key in kept_rows:
                    payload_json = _canonical(payload)
                    stored_payload = payload_json
                    payload_encrypted = 0
                    if ev_key is not None:
                        stored_payload = encrypt_event_payload(
                            payload_json, ev_key,
                            event_id=event_id, event_type=etype,
                            created_at=created_at, master_key=master_key,
                        )
                        payload_encrypted = 1
                    material = _event_hash_material(
                        previous_hash, event_id, etype, created_at,
                        stored_payload, idem_key,
                    )
                    event_hash = hashlib.sha256(material.encode()).hexdigest()
                    dst_db.execute(
                        "INSERT INTO events(event_id,event_type,created_at,payload_json,"
                        "previous_hash,event_hash,idempotency_key,payload_encrypted) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        (event_id, etype, created_at, stored_payload,
                         previous_hash, event_hash, idem_key, payload_encrypted),
                    )
                    previous_hash = event_hash
                dst_db.commit()
            except Exception:
                dst_db.rollback()
                raise

            # Switch to DELETE journal + VACUUM before atomic swap so no stale WAL accompanies tmp_path.
            dst_db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            dst_db.execute("PRAGMA journal_mode=DELETE")
            dst_db.execute("VACUUM")
            verified, reason = dst_store.verify_chain()
            if not verified:
                raise RuntimeError(f"compacted EventStore failed verify_chain: {reason}")
        finally:
            dst_store.close()
    finally:
        src_store.close()

    try:
        orig_mode = src.stat().st_mode & 0o777
        os.chmod(tmp_path, orig_mode or 0o600)
    except OSError:
        pass
    os.replace(tmp_path, src)
    for ext in ("-wal", "-shm"):
        side = Path(str(src) + ext)
        if side.exists():
            try:
                side.unlink()
            except OSError:
                pass
    after_bytes = _total_size(src)
    return {
        "db_path": str(src),
        "dry_run": False,
        "before_bytes": before_bytes,
        "after_bytes": after_bytes,
        "saved_bytes": max(0, before_bytes - after_bytes),
        "events_before": events_before,
        "events_after": len(kept_rows),
        "canary_dropped": canary_dropped,
        "browser_network_slimmed": browser_network_slimmed,
        "chain_verified": True,
    }
