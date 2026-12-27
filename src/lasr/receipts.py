"""Deterministic evidence receipts: exact contiguous slice and line numbers.

A receipt records where a verbatim quote occurs in an evidence blob. It is
computed from immutable bytes only, accepts CRLF/LF newline normalization,
and downgrades quotes larger than the receipt cap to ``progress`` so a huge
quote never turns into an unbounded proof blob.
"""
from __future__ import annotations

import hashlib

MAX_RECEIPT_CHARS = 4_000


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def compile_receipt(content: str, quote: str, *,
                     max_receipt_chars: int = MAX_RECEIPT_CHARS) -> dict | None:
    """Return a receipt for ``quote`` inside ``content``, or None if absent.

    Exact substring matching wins. When only the CRLF/LF-normalized quote
    matches, the receipt records ``match: "normalized_crlf_lf"``. Quotes
    longer than ``max_receipt_chars`` are recorded with ``status: "progress"``
    and ``truncated: True`` instead of ``status: "verified"``.
    """
    if not isinstance(content, str) or not isinstance(quote, str) or not quote:
        return None
    if max_receipt_chars < 1:
        raise ValueError("max_receipt_chars must be >= 1")
    index = content.find(quote)
    if index >= 0:
        source_text = content
        matched_text = quote
        match_kind = "exact"
    else:
        source_text = _normalize_newlines(content)
        matched_text = _normalize_newlines(quote)
        if not matched_text:
            return None
        index = source_text.find(matched_text)
        if index < 0:
            return None
        match_kind = "normalized_crlf_lf"
    end = index + len(matched_text)
    line_start = source_text.count("\n", 0, index) + 1
    line_end = line_start + matched_text.count("\n")
    oversized = len(matched_text) > max_receipt_chars
    return {
        "status": "progress" if oversized else "verified",
        "match": match_kind,
        "start": index,
        "end": end,
        "line_start": line_start,
        "line_end": line_end,
        "quote_chars": len(matched_text),
        "content_chars": len(source_text),
        "content_sha256": hashlib.sha256(
            source_text.encode("utf-8", "replace")).hexdigest(),
        "truncated": oversized,
        "receipt": matched_text[:max_receipt_chars],
    }
