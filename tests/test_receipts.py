"""Deterministic evidence receipt tests."""
from __future__ import annotations

from lasr.receipts import compile_receipt
from lasr.store import EventStore
from lasr.verifier import IndependentEvidenceVerifier


def test_exact_receipt_records_slice_and_lines():
    content = "first line\nsecond line: password reset token\nthird line"
    quote = "password reset token"
    receipt = compile_receipt(content, quote)
    assert receipt is not None
    assert receipt["status"] == "verified"
    assert receipt["match"] == "exact"
    assert receipt["line_start"] == 2
    assert receipt["line_end"] == 2
    assert receipt["start"] == content.index(quote)
    assert receipt["end"] == content.index(quote) + len(quote)
    assert receipt["receipt"] == quote
    assert receipt["truncated"] is False
    assert len(receipt["content_sha256"]) == 64


def test_receipt_normalizes_crlf_and_lf_only():
    content = "header\r\nline one\r\nline two\r\nfooter"
    receipt = compile_receipt(content, "line one\nline two")
    assert receipt is not None
    assert receipt["match"] == "normalized_crlf_lf"
    assert receipt["status"] == "verified"
    assert receipt["line_start"] == 2
    assert receipt["line_end"] == 3


def test_receipt_rejects_absent_or_empty_quote():
    assert compile_receipt("hello world", "missing") is None
    assert compile_receipt("hello world", "") is None
    assert compile_receipt("hello world", "\r\n") is None


def test_receipt_downgrades_oversized_quote_to_progress():
    content = "x" * 50
    receipt = compile_receipt(content, content, max_receipt_chars=10)
    assert receipt is not None
    assert receipt["status"] == "progress"
    assert receipt["truncated"] is True
    assert receipt["receipt"] == "x" * 10
    assert receipt["quote_chars"] == 50


def test_verifier_stores_receipts_in_verified_event():
    store = EventStore(":memory:")
    try:
        body = b"line1\r\nline2 proof here\r\nline3"
        digest = store.put_evidence(body, "text/plain", run_id="r1",
                                    tool="http_request", tool_call_id="c1")
        verified = IndependentEvidenceVerifier(store).verify(
            "finding-r", digest, ["line2 proof here"], 3)
        assert verified.receipts[0]["line_start"] == 2
        event = store.events_by_type("finding.verified")[-1]
        assert event.payload["receipts"][0]["receipt"] == "line2 proof here"
    finally:
        store.close()
