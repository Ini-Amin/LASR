"""Inert, local evidence inspection for human operators.

This module neither classifies targets nor executes, fetches, or opens artifacts.
Its output is untrusted data and must be displayed as plain text, not markup.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass


MAX_PREVIEW_BYTES = 16_384
_DIGEST = re.compile(r"[0-9a-f]{64}")
# Escape terminal controls, non-ASCII bytes, and markup punctuation.
_LITERAL = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,_-")


class EvidenceIntegrityError(ValueError):
    """The supplied bytes do not match their expected evidence digest."""


@dataclass(frozen=True)
class EvidencePreview:
    sha256: str
    byte_length: int
    displayed_bytes: int
    truncated: bool
    escaped_text: str


def preview_evidence(content: bytes, expected_sha256: str, *,
                     max_preview_bytes: int = 4096) -> EvidencePreview:
    """Verify already-held bytes and produce a bounded, inert human preview.

    No source bytes are modified. This is not a secret redaction or a malware
    verdict. Keep the preview private and use a plain-text renderer.
    """
    if not isinstance(content, bytes):
        raise TypeError("content must be immutable bytes")
    if not isinstance(expected_sha256, str) or not _DIGEST.fullmatch(expected_sha256):
        raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
    if type(max_preview_bytes) is not int or not 1 <= max_preview_bytes <= MAX_PREVIEW_BYTES:
        raise ValueError("invalid preview byte limit")
    actual = hashlib.sha256(content).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256):
        raise EvidenceIntegrityError("evidence digest mismatch")
    sample = content[:max_preview_bytes]
    escaped = "".join(chr(b) if b in _LITERAL else f"\\x{b:02x}" for b in sample)
    return EvidencePreview(actual, len(content), len(sample),
                           len(sample) < len(content), escaped)
