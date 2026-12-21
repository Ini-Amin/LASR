"""Tests for opt-in event payload-at-rest encryption."""
from __future__ import annotations

import json
import sqlite3

import pytest

from lasr.budget import BudgetLedger
from lasr.evidence_crypto import EvidenceDecryptionError
from lasr.store import EventStore, IdempotencyConflict
from lasr.taint import TaintTracker


def _raw_payload(store: EventStore, seq: int) -> tuple[str, int]:
    row = store._db.execute(
        "SELECT payload_json, payload_encrypted FROM events WHERE seq=?",
        (seq,)).fetchone()
    return str(row["payload_json"]), int(row["payload_encrypted"])


def test_event_payloads_are_encrypted_at_rest_with_store_key(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db, evidence_key="operator-key")
    try:
        payload = {
            "raw_headers": "Cookie: session=topsecret-cookie",
            "note": "Authorization: Bearer very-secret-token",
        }
        record = store.append("hunt.tool_result", payload)
        stored, encrypted = _raw_payload(store, record.seq)
        assert encrypted == 1
        assert "topsecret-cookie" not in stored
        assert "very-secret-token" not in stored
        with pytest.raises(json.JSONDecodeError):
            json.loads(stored)

        assert record.payload == payload
        assert store.get_event(record.seq).payload == payload
        assert store.list_events()[0].payload == payload
        assert store.events_by_type("hunt.tool_result")[0].payload == payload
        assert store.verify_chain() == (True, None)
        assert db.stat().st_mode & 0o777 == 0o600
    finally:
        store.close()


def test_encrypted_event_payload_requires_key_and_rejects_wrong_key(tmp_path, monkeypatch):
    monkeypatch.delenv("LASR_EVIDENCE_KEY", raising=False)
    db = tmp_path / "lasr.db"
    writer = EventStore(db, evidence_key="right-key")
    try:
        record = writer.append("hunt.note", {"text": "sensitive"})
    finally:
        writer.close()

    missing = EventStore(db)
    try:
        with pytest.raises(EvidenceDecryptionError):
            missing.get_event(record.seq)
        with pytest.raises(EvidenceDecryptionError):
            missing.list_events()
    finally:
        missing.close()

    wrong = EventStore(db, evidence_key="wrong-key")
    try:
        with pytest.raises(EvidenceDecryptionError):
            wrong.events_by_type("hunt.note")
    finally:
        wrong.close()

    reader = EventStore(db, evidence_key="right-key")
    try:
        assert reader.get_event(record.seq).payload == {"text": "sensitive"}
    finally:
        reader.close()


def test_encrypted_event_payload_tamper_breaks_auth_and_chain(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db, evidence_key="operator-key")
    try:
        record = store.append("hunt.note", {"text": "tamper-target"})
        stored, _ = _raw_payload(store, record.seq)
        replacement = ("A" if stored[0] != "A" else "B") + stored[1:]
    finally:
        store.close()

    conn = sqlite3.connect(db)
    try:
        conn.execute("DROP TRIGGER events_no_update")
        conn.execute("UPDATE events SET payload_json=? WHERE seq=?",
                     (replacement, record.seq))
        conn.commit()
    finally:
        conn.close()

    reader = EventStore(db, evidence_key="operator-key")
    try:
        assert reader.verify_chain() == (False, record.seq)
        with pytest.raises(EvidenceDecryptionError):
            reader.get_event(record.seq)
    finally:
        reader.close()


def test_legacy_plaintext_events_stay_readable_and_new_events_encrypt(tmp_path):
    db = tmp_path / "lasr.db"
    plain = EventStore(db)
    try:
        legacy = plain.append("hunt.note", {"text": "legacy-plaintext"})
        assert _raw_payload(plain, legacy.seq)[1] == 0
    finally:
        plain.close()

    keyed = EventStore(db, evidence_key="new-key")
    try:
        assert keyed.get_event(legacy.seq).payload == {"text": "legacy-plaintext"}
        fresh = keyed.append("hunt.note", {"text": "new-secret"})
        stored, encrypted = _raw_payload(keyed, fresh.seq)
        assert encrypted == 1
        assert "new-secret" not in stored
        assert keyed.get_event(fresh.seq).payload == {"text": "new-secret"}
        assert keyed.verify_chain() == (True, None)
    finally:
        keyed.close()


def test_encrypted_idempotency_compares_plaintext_payloads(tmp_path):
    store = EventStore(tmp_path / "lasr.db", evidence_key="operator-key")
    try:
        first = store.append("hunt.note", {"text": "same"}, idempotency_key="key-1")
        second = store.append("hunt.note", {"text": "same"}, idempotency_key="key-1")
        assert second.seq == first.seq
        assert second.payload == {"text": "same"}
        with pytest.raises(IdempotencyConflict):
            store.append("hunt.note", {"text": "different"}, idempotency_key="key-1")
    finally:
        store.close()


def test_keyed_store_decrypts_payloads_for_budget_and_taint_consumers(tmp_path):
    store = EventStore(tmp_path / "lasr.db", evidence_key="operator-key")
    try:
        ledger = BudgetLedger(store)
        row = ledger.record("obj", "provider-a", "model-x",
                            input_tokens=10, output_tokens=2,
                            cost_usd=0.01, metadata={"secret": "usage-note"})
        assert row["input_tokens"] == 10
        assert ledger.summary(objective_id="obj")["calls"] == 1

        tracker = TaintTracker(store, "run-1")
        tracker.mark(origin="http_request", reason="deception_signal",
                     confidence=0.9, source_sha256="a" * 64, intent_id="i1")
        assert len(tracker.labels()) == 1
    finally:
        store.close()
