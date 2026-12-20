"""Tests for opt-in evidence-at-rest authenticated encryption."""
from __future__ import annotations

import hashlib
import sqlite3

import pytest

from lasr.evidence_crypto import (EvidenceDecryptionError,
                                  decrypt_evidence, encrypt_evidence)
from lasr.store import EventStore

PLAINTEXT = b"session=topsecret-cookie; Authorization: Bearer very-secret-token"


def test_crypto_roundtrip_and_tamper_detection():
    key = "operator-evidence-key"
    envelope = encrypt_evidence(PLAINTEXT, key)
    assert envelope != PLAINTEXT
    assert PLAINTEXT not in envelope
    assert decrypt_evidence(envelope, key) == PLAINTEXT

    tampered = bytearray(envelope)
    tampered[len(envelope) // 2] ^= 0x01
    with pytest.raises(EvidenceDecryptionError):
        decrypt_evidence(bytes(tampered), key)
    with pytest.raises(EvidenceDecryptionError):
        decrypt_evidence(envelope, "wrong-key")
    with pytest.raises(EvidenceDecryptionError):
        decrypt_evidence(envelope[:12], key)


def test_store_encrypts_at_rest_with_parameter_key_and_reads_transparently(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db, evidence_key="operator-key")
    try:
        digest = store.put_evidence(PLAINTEXT, "text/plain",
                                    run_id="r1", tool="http_request")
        raw = store._db.execute(
            "SELECT content, byte_length FROM evidence_blobs WHERE sha256=?",
            (digest,)).fetchone()
        assert raw["byte_length"] == len(PLAINTEXT)
        stored = bytes(raw["content"])
        assert stored.startswith(b"LASR-ENC2")
        assert PLAINTEXT not in stored
        assert b"topsecret-cookie" not in stored
        assert digest == hashlib.sha256(PLAINTEXT).hexdigest()
        assert store.get_evidence(digest) == PLAINTEXT
        assert store.evidence_provenance(digest)[0]["run_id"] == "r1"
        assert db.stat().st_mode & 0o777 == 0o600
    finally:
        store.close()


def test_store_reads_encrypted_blob_with_env_key(tmp_path, monkeypatch):
    db = tmp_path / "lasr.db"
    monkeypatch.setenv("LASR_EVIDENCE_KEY", "env-secret")
    writer = EventStore(db)
    try:
        digest = writer.put_evidence(PLAINTEXT, "text/plain")
    finally:
        writer.close()
    assert digest == hashlib.sha256(PLAINTEXT).hexdigest()

    reader = EventStore(db)
    try:
        raw = reader._db.execute(
            "SELECT content FROM evidence_blobs WHERE sha256=?",
            (digest,)).fetchone()["content"]
        assert bytes(raw).startswith(b"LASR-ENC2")
        assert reader.get_evidence(digest) == PLAINTEXT
    finally:
        reader.close()

    monkeypatch.setenv("LASR_EVIDENCE_KEY", "different-key")
    wrong = EventStore(db)
    try:
        with pytest.raises(EvidenceDecryptionError):
            wrong.get_evidence(digest)
    finally:
        wrong.close()


def test_store_wrong_key_and_tampered_blob_raise(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db, evidence_key="right-key")
    try:
        digest = store.put_evidence(PLAINTEXT, "text/plain")
    finally:
        store.close()

    wrong = EventStore(db, evidence_key="wrong-key")
    try:
        with pytest.raises(EvidenceDecryptionError):
            wrong.get_evidence(digest)
    finally:
        wrong.close()

    tampered_digest = "f" * 64
    conn = sqlite3.connect(db)
    try:
        envelope = bytearray(encrypt_evidence(b"tamper-me", "right-key"))
        envelope[-1] ^= 0x01
        conn.execute(
            "INSERT INTO evidence_blobs(sha256,media_type,byte_length,content,"
            "created_at,encrypted) VALUES(?,?,?,?,?,?)",
            (tampered_digest, "text/plain", len(b"tamper-me"),
             sqlite3.Binary(bytes(envelope)),
             "2026-01-01T00:00:00+00:00", 1))
        conn.commit()
    finally:
        conn.close()
    reader = EventStore(db, evidence_key="right-key")
    try:
        with pytest.raises(EvidenceDecryptionError):
            reader.get_evidence(tampered_digest)
    finally:
        reader.close()


def test_store_plaintext_default_and_legacy_blobs_remain_readable(tmp_path, monkeypatch):
    monkeypatch.delenv("LASR_EVIDENCE_KEY", raising=False)
    db = tmp_path / "lasr.db"
    plain = EventStore(db)
    try:
        digest = plain.put_evidence(PLAINTEXT, "text/plain")
        raw = plain._db.execute(
            "SELECT content FROM evidence_blobs WHERE sha256=?",
            (digest,)).fetchone()["content"]
        assert bytes(raw) == PLAINTEXT
    finally:
        plain.close()

    with_key = EventStore(db, evidence_key="new-key")
    try:
        assert with_key.get_evidence(digest) == PLAINTEXT
        new_digest = with_key.put_evidence(b"new-secret", "text/plain")
        raw_new = with_key._db.execute(
            "SELECT content FROM evidence_blobs WHERE sha256=?",
            (new_digest,)).fetchone()["content"]
        assert bytes(raw_new).startswith(b"LASR-ENC2")
        assert with_key.get_evidence(new_digest) == b"new-secret"
    finally:
        with_key.close()


def test_store_encrypted_blob_requires_key_to_read(tmp_path, monkeypatch):
    monkeypatch.delenv("LASR_EVIDENCE_KEY", raising=False)
    db = tmp_path / "lasr.db"
    store = EventStore(db, evidence_key="key")
    try:
        digest = store.put_evidence(PLAINTEXT, "text/plain")
    finally:
        store.close()
    no_key = EventStore(db)
    try:
        with pytest.raises(EvidenceDecryptionError):
            no_key.get_evidence(digest)
    finally:
        no_key.close()

def test_store_explicit_encrypted_flag_does_not_sniff_plaintext_prefix(tmp_path, monkeypatch):
    monkeypatch.delenv("LASR_EVIDENCE_KEY", raising=False)
    db = tmp_path / "lasr.db"
    plaintext = b"LASR-ENC1 this is ordinary plaintext HTML, not an envelope"
    writer = EventStore(db)
    try:
        digest = writer.put_evidence(plaintext, "text/html")
        row = writer._db.execute(
            "SELECT encrypted FROM evidence_blobs WHERE sha256=?",
            (digest,)).fetchone()
        assert int(row["encrypted"]) == 0
    finally:
        writer.close()
    keyed = EventStore(db, evidence_key="operator-key")
    try:
        assert keyed.get_evidence(digest) == plaintext
    finally:
        keyed.close()

def test_store_encrypted_flag_and_aad_bind_digest_and_media_type(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db, evidence_key="operator-key")
    try:
        digest = store.put_evidence(PLAINTEXT, "text/plain")
        row = store._db.execute(
            "SELECT encrypted, content FROM evidence_blobs WHERE sha256=?",
            (digest,)).fetchone()
        assert int(row["encrypted"]) == 1
        assert bytes(row["content"]).startswith(b"LASR-ENC2")
        copied = bytes(row["content"])
    finally:
        store.close()

    forged_digest = "f" * 64
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            "INSERT INTO evidence_blobs(sha256,media_type,byte_length,content,"
            "created_at,encrypted) VALUES(?,?,?,?,?,?)",
            (forged_digest, "text/plain", len(PLAINTEXT), sqlite3.Binary(copied),
             "2026-01-01T00:00:00+00:00", 1))
        conn.commit()
    finally:
        conn.close()
    reader = EventStore(db, evidence_key="operator-key")
    try:
        with pytest.raises(EvidenceDecryptionError):
            reader.get_evidence(forged_digest)
    finally:
        reader.close()

def test_crypto_uses_salted_envelope_and_binds_aad():
    aad = b"digest=abc|media_type=text/plain"
    envelope = encrypt_evidence(PLAINTEXT, "operator-key", aad=aad)
    assert envelope.startswith(b"LASR-ENC2")
    second = encrypt_evidence(PLAINTEXT, "operator-key", aad=aad)
    assert envelope != second
    assert decrypt_evidence(envelope, "operator-key", aad=aad) == PLAINTEXT
    with pytest.raises(EvidenceDecryptionError):
        decrypt_evidence(envelope, "operator-key", aad=b"different")
    tampered = bytearray(envelope)
    tampered[len(b"LASR-ENC2") + 1] ^= 0x01
    with pytest.raises(EvidenceDecryptionError):
        decrypt_evidence(bytes(tampered), "operator-key", aad=aad)
