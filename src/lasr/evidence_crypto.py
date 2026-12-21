"""Authenticated encryption envelope for opt-in evidence-at-rest protection.

Stdlib-only construction: salted scrypt key derivation, per-blob random nonce,
HMAC-SHA256 counter-mode keystream, and encrypt-then-MAC authentication with
caller-supplied associated data (digest and media type in the store). This is
a defensive at-rest layer, not a substitute for full-disk or KMS encryption.
"""
from __future__ import annotations

import base64
import binascii
from functools import lru_cache
import hashlib
import hmac
import os

MAGIC = b"LASR-ENC1"
MAGIC_V2 = b"LASR-ENC2"
MAGIC_V3 = b"LASR-ENC3"
SALT_BYTES = 16
NONCE_BYTES = 16
TAG_BYTES = 32
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024


class EvidenceDecryptionError(ValueError):
    """Evidence blob failed authentication or could not be decrypted."""


def _key_bytes(key: str | bytes) -> bytes:
    if isinstance(key, bytes):
        raw = key
    else:
        raw = str(key).encode("utf-8")
    if not raw:
        raise ValueError("evidence encryption key must be non-empty")
    return raw


def _legacy_subkeys(key: str | bytes) -> tuple[bytes, bytes]:
    raw = _key_bytes(key)
    enc_key = hmac.new(raw, b"lasr-evidence-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(raw, b"lasr-evidence-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


@lru_cache(maxsize=256)
def _derive_subkeys_cached(raw: bytes, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.scrypt(
        raw, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM, dklen=64)
    return material[:32], material[32:]


def _derive_subkeys(key: str | bytes, salt: bytes) -> tuple[bytes, bytes]:
    return _derive_subkeys_cached(_key_bytes(key), bytes(salt))


def derive_master_key(key: str | bytes, db_salt: bytes) -> bytes:
    """Derive a per-database scrypt master key once per store open."""
    raw = _key_bytes(key)
    salt = bytes(db_salt)
    if len(salt) < SALT_BYTES:
        raise ValueError("database salt must be at least 16 bytes")
    return hashlib.scrypt(
        raw, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM, dklen=32)


def _subkeys_from_master(master_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    if not isinstance(master_key, (bytes, bytearray, memoryview)) \
            or len(master_key) < 32:
        raise ValueError("master_key must be at least 32 bytes")
    key = bytes(master_key)
    enc_key = hmac.new(key, b"lasr-v3-enc\x00" + salt, hashlib.sha256).digest()
    mac_key = hmac.new(key, b"lasr-v3-mac\x00" + salt, hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    if length <= 0:
        return b""
    blocks: list[bytes] = []
    produced = 0
    counter = 0
    while produced < length:
        block = hmac.new(
            enc_key, nonce + counter.to_bytes(8, "big"),
            hashlib.sha256).digest()
        blocks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def _xor_bytes(data: bytes, stream: bytes) -> bytes:
    if not data:
        return b""
    combined = int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")
    return combined.to_bytes(len(data), "big")


def _tag_material(magic: bytes, salt: bytes, nonce: bytes, aad: bytes,
                  ciphertext: bytes) -> bytes:
    return (magic + salt + nonce + len(aad).to_bytes(8, "big") + aad
            + ciphertext)


def evidence_aad(sha256: str, media_type: str) -> bytes:
    """Associated data binding ciphertext to its content digest and media type."""
    return f"sha256={sha256}\x00media_type={media_type}".encode("utf-8")

def event_payload_aad(event_id: str, event_type: str,
                      created_at: str) -> bytes:
    """Associated data binding an encrypted event payload to its ledger row."""
    return (f"event_id={event_id}\x00event_type={event_type}"
            f"\x00created_at={created_at}").encode("utf-8")

def encrypt_with_master_key(plaintext: bytes, master_key: bytes, *,
                            aad: bytes = b"") -> bytes:
    """Encrypt with a per-DB scrypt master key and per-record HKDF salt."""
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise TypeError("evidence plaintext must be bytes")
    if not isinstance(aad, (bytes, bytearray, memoryview)):
        raise TypeError("evidence aad must be bytes")
    data = bytes(plaintext)
    aad_bytes = bytes(aad)
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    enc_key, mac_key = _subkeys_from_master(master_key, salt)
    stream = _keystream(enc_key, nonce, len(data))
    ciphertext = _xor_bytes(data, stream)
    tag = hmac.new(
        mac_key, _tag_material(MAGIC_V3, salt, nonce, aad_bytes, ciphertext),
        hashlib.sha256).digest()
    return MAGIC_V3 + salt + nonce + ciphertext + tag


def decrypt_with_master_key(envelope: bytes, master_key: bytes, *,
                            aad: bytes = b"") -> bytes:
    if not isinstance(envelope, (bytes, bytearray, memoryview)):
        raise EvidenceDecryptionError("evidence envelope must be bytes")
    if not isinstance(aad, (bytes, bytearray, memoryview)):
        raise TypeError("evidence aad must be bytes")
    data = bytes(envelope)
    aad_bytes = bytes(aad)
    header = len(MAGIC_V3) + SALT_BYTES + NONCE_BYTES
    if not data.startswith(MAGIC_V3) or len(data) < header + TAG_BYTES:
        raise EvidenceDecryptionError("evidence envelope is truncated or invalid")
    salt = data[len(MAGIC_V3):len(MAGIC_V3) + SALT_BYTES]
    nonce = data[len(MAGIC_V3) + SALT_BYTES:header]
    ciphertext = data[header:-TAG_BYTES]
    tag = data[-TAG_BYTES:]
    enc_key, mac_key = _subkeys_from_master(master_key, salt)
    expected = hmac.new(
        mac_key, _tag_material(MAGIC_V3, salt, nonce, aad_bytes, ciphertext),
        hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise EvidenceDecryptionError(
            "evidence authentication failed (wrong key or tampered data)")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    return _xor_bytes(ciphertext, stream)


def encrypt_event_payload(payload_json: str, key: str | bytes, *,
                          event_id: str, event_type: str,
                          created_at: str,
                          master_key: bytes | None = None) -> str:
    """Encrypt a canonical event payload JSON string into base64 ASCII text."""
    aad = event_payload_aad(event_id, event_type, created_at)
    raw_bytes = payload_json.encode("utf-8")
    if master_key is not None:
        envelope = encrypt_with_master_key(raw_bytes, master_key, aad=aad)
    else:
        envelope = encrypt_evidence(raw_bytes, key, aad=aad)
    return base64.b64encode(envelope).decode("ascii")

def decrypt_event_payload(stored: str | bytes, key: str | bytes, *,
                          event_id: str, event_type: str,
                          created_at: str,
                          master_key: bytes | None = None) -> str:
    """Decrypt an event payload envelope stored as base64 ASCII text."""
    aad = event_payload_aad(event_id, event_type, created_at)
    try:
        if isinstance(stored, (bytes, bytearray, memoryview)):
            raw = bytes(stored)
        else:
            raw = str(stored).encode("ascii")
        envelope = base64.b64decode(raw, validate=True)
        if envelope.startswith(MAGIC_V3):
            if master_key is None:
                raise EvidenceDecryptionError(
                    "encrypted event payload requires a derived master key")
            plaintext = decrypt_with_master_key(envelope, master_key, aad=aad)
        else:
            plaintext = decrypt_evidence(envelope, key, aad=aad)
        return plaintext.decode("utf-8")
    except (EvidenceDecryptionError, ValueError, TypeError,
            binascii.Error, UnicodeDecodeError) as exc:
        raise EvidenceDecryptionError(
            "encrypted event payload failed authentication or decoding") from exc


def is_encrypted_evidence(content: bytes | bytearray | memoryview | None) -> bool:
    """Legacy format check; EventStore uses the explicit encrypted column."""
    if not isinstance(content, (bytes, bytearray, memoryview)):
        return False
    data = bytes(content)
    return (data.startswith(MAGIC_V3)
            or data.startswith(MAGIC_V2)
            or data.startswith(MAGIC))


def encrypt_evidence(plaintext: bytes, key: str | bytes, *,
                     aad: bytes = b"") -> bytes:
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise TypeError("evidence plaintext must be bytes")
    if not isinstance(aad, (bytes, bytearray, memoryview)):
        raise TypeError("evidence aad must be bytes")
    data = bytes(plaintext)
    aad_bytes = bytes(aad)
    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    enc_key, mac_key = _derive_subkeys(key, salt)
    stream = _keystream(enc_key, nonce, len(data))
    ciphertext = _xor_bytes(data, stream)
    tag = hmac.new(
        mac_key, _tag_material(MAGIC_V2, salt, nonce, aad_bytes, ciphertext),
        hashlib.sha256).digest()
    return MAGIC_V2 + salt + nonce + ciphertext + tag


def _decrypt_v2(data: bytes, key: str | bytes, aad: bytes) -> bytes:
    header = len(MAGIC_V2) + SALT_BYTES + NONCE_BYTES
    if len(data) < header + TAG_BYTES:
        raise EvidenceDecryptionError("evidence envelope is truncated or invalid")
    salt = data[len(MAGIC_V2):len(MAGIC_V2) + SALT_BYTES]
    nonce = data[len(MAGIC_V2) + SALT_BYTES:header]
    ciphertext = data[header:-TAG_BYTES]
    tag = data[-TAG_BYTES:]
    enc_key, mac_key = _derive_subkeys(key, salt)
    expected = hmac.new(
        mac_key, _tag_material(MAGIC_V2, salt, nonce, aad, ciphertext),
        hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise EvidenceDecryptionError(
            "evidence authentication failed (wrong key or tampered data)")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    return _xor_bytes(ciphertext, stream)


def _decrypt_legacy_v1(data: bytes, key: str | bytes) -> bytes:
    header = len(MAGIC) + NONCE_BYTES
    if len(data) < header + TAG_BYTES:
        raise EvidenceDecryptionError("evidence envelope is truncated or invalid")
    nonce = data[len(MAGIC):header]
    ciphertext = data[header:-TAG_BYTES]
    tag = data[-TAG_BYTES:]
    enc_key, mac_key = _legacy_subkeys(key)
    expected = hmac.new(mac_key, MAGIC + nonce + ciphertext,
                        hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise EvidenceDecryptionError(
            "evidence authentication failed (wrong key or tampered data)")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    return _xor_bytes(ciphertext, stream)


def decrypt_evidence(envelope: bytes, key: str | bytes, *,
                     aad: bytes = b"") -> bytes:
    if not isinstance(envelope, (bytes, bytearray, memoryview)):
        raise EvidenceDecryptionError("evidence envelope must be bytes")
    if not isinstance(aad, (bytes, bytearray, memoryview)):
        raise TypeError("evidence aad must be bytes")
    data = bytes(envelope)
    aad_bytes = bytes(aad)
    if data.startswith(MAGIC_V2):
        return _decrypt_v2(data, key, aad_bytes)
    if data.startswith(MAGIC):
        if aad_bytes:
            raise EvidenceDecryptionError(
                "legacy evidence envelope does not authenticate associated data")
        return _decrypt_legacy_v1(data, key)
    raise EvidenceDecryptionError("evidence envelope is truncated or invalid")


def evidence_digest(content: bytes) -> str:
    return hashlib.sha256(bytes(content)).hexdigest()
