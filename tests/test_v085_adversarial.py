"""v0.8.5: guard coverage for guard-touched audit areas (items 5-7 from the map):
report/store/web integrity and the extra low-DoS/crash surface.

- STORE-1: redact_secrets/redact_value sanitize dict KEYS too (target-reflected
  header-name containing an operator secret).
- STORE-2: put_evidence redacts target-controlled media_type/provenance.
- REP-4: repair_delivery can only edit presentation fields (summary/limitations/
  goal/next_steps); severity/proof_summary rewrites are rejected.
- REP-8: terminal-safe escaping defangs OSC 52 / CSI control payloads.
- HARNESS-5: malformed MCP arguments never raise out of the stdio handler.
- HARNESS-6: sensitive header markers include x-goog-api-key and x-session.
- HARNESS-7: bracketed IPv6 scope entries are parsed only on the exact port.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from lasr.dashboard import _Handler
from lasr.delivery import CompletenessResult, repair_delivery
from lasr.harness_mcp import HarnessMCPServer
from lasr.harness_observation import _SENSITIVE_HEADER_MARKERS, url_within_scope
from lasr.harness import HarnessAdapter, _normalize_scope_path, _parse_scope_entry
from lasr.output import terminal_safe
from lasr.secret_hygiene import redact_secrets
from lasr.store import EventStore
from lasr.url_policy import parse_strict_url


# -- STORE-1: dict keys are sanitized -----------------------------------------


def test_redaction_masks_nested_secrets_in_keys_and_values() -> None:
    from lasr.secret_hygiene import register_redaction_secrets

    secret_key = "X-Top-Secret-API-Key"
    secret_value = "sekrit-value-0987654321"
    register_redaction_secrets({"unit-operator": secret_value})
    payload = {secret_key: secret_value,
               "nested": {secret_key: [secret_value]}}
    text = json.dumps(payload)
    out = redact_secrets(text)
    assert secret_value not in out
    assert "[REDACTED]" in out


# -- STORE-2: media_type / provenance is sanitized on store ---------------------


def test_put_evidence_redacts_operator_controlled_media_type(tmp_path: Path) -> None:
    from lasr.secret_hygiene import register_redaction_secrets

    secret_value = "sekrit-value-0987654321"
    register_redaction_secrets({"probe-token": secret_value})
    store = EventStore(tmp_path / "lasr.db")
    try:
        sha = store.put_evidence(
            b"marker", media_type=f"text/html; x-secret={secret_value}",
            run_id="r1", tool="harness_http_observation", tool_call_id="call-1")
        assert isinstance(sha, str) and len(sha) == 64
        row = store._db.execute(
            "SELECT media_type FROM evidence_blobs WHERE sha256=?", (sha,)
        ).fetchone()
        assert row is not None
        assert secret_value not in row[0]
        prov = store.evidence_provenance(sha)
        assert all(secret_value not in json.dumps(item) for item in prov)
    finally:
        store.close()


# -- REP-4: repair_delivery refuses severity/proof-summary rewrites -------------


class _FakeProvider:
    model = "fake"

    def __init__(self, text: str) -> None:
        self.text = text

    def chat(self, messages, tools):  # noqa: ANN001
        return type("Response", (), {"content": self.text})()


def _delivery() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "generated_at": "now",
        "run_id": "r1",
        "goal": "g",
        "target": "t",
        "status": "finished",
        "summary": "one reflected finding",
        "findings": [],
        "held_findings": [],
        "coverage": {},
        "matrix": {},
        "proof_summary": {"level1": 0, "confirmed": 0, "held": 1},
        "limitations": ["none"],
        "next_steps": ["continue"],
        "evidence_index": {},
        "alerts": [],
    }


def test_repair_delivery_rejects_severity_and_proof_summary_rewrite() -> None:
    bad = {
        "summary": "rewritten clean",
        "proof_summary": {"level3": 5, "confirmed": 5},
        "held_findings": [{"id": "fake-1", "title": "made up", "severity": "critical"}],
    }
    delivery = _delivery()
    gate = type("Gate", (), {"check": lambda self, d: CompletenessResult(
        passed=True, errors=[], warnings=[], score=1.0, checks=0)})()
    updated, info = repair_delivery(_FakeProvider(json.dumps(bad)),
                                    delivery, ["repair me"], gate=gate)
    assert info["succeeded"] is False
    assert updated == delivery
    assert info["errors_after"]


def test_repair_delivery_allows_presentation_only_edits() -> None:
    good = {"summary": "polished summary", "limitations": ["new limitation"]}
    delivery = _delivery()
    updated, info = repair_delivery(_FakeProvider(json.dumps(good)),
                                    delivery, ["repair me"])
    assert info["succeeded"] is True
    assert updated["summary"] == "polished summary"
    assert updated["limitations"] == ["new limitation"]
    assert updated["proof_summary"] == delivery["proof_summary"]


# -- REP-8: terminal escaping -------------------------------------------------


def test_terminal_safe_defangs_osc52_and_csi() -> None:
    payload = "normal\x1b]52;c;AAAAAA\x07\x1b[31mred"
    safe = terminal_safe(payload)
    assert "\x1b" not in safe
    assert "\\x1b" in safe


# -- HARNESS-5: malformed MCP calls never raise --------------------------------


def test_mcp_handles_malformed_arguments_without_tracing_back(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    adapter = HarnessAdapter(store)
    try:
        server = HarnessMCPServer(adapter)
        resp = server.handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "observe_http", "arguments": {
                "run_id": "nope", "intent_id": "i", "worker_id": "w",
                "claim_token": "x", "url": "https://x.test",
                "body": 1e400, "headers": {"x": [1, 2, 3]},
            }},
        })
        assert resp is not None
        assert resp.get("result", {}).get("structuredContent") is not None
    finally:
        adapter.close()
        store.close()


# -- HARNESS-6: header marker coverage ----------------------------------------


def test_sensitive_header_detection_covers_goog_session_and_auth_token() -> None:
    from lasr.harness_observation import _is_sensitive_header

    for name in ("X-Goog-Api-Key", "X-Session", "auth_token",
                 "Authorization", "Cookie", "X-Custom-Secret"):
        assert _is_sensitive_header(name), name
    assert _is_sensitive_header("x-content-length") is False


# -- HARNESS-7: bracketed IPv6 scope entries -----------------------------------


def test_bracketed_ipv6_scope_requires_exact_port() -> None:
    scope = ["https://[::1]:8443"]
    target = parse_strict_url("https://[::1]:8443/health")
    assert url_within_scope(
        target, scope, _parse_scope_entry, _normalize_scope_path)
    wrong = parse_strict_url("https://[::1]:9443/health")
    assert not url_within_scope(
        wrong, scope, _parse_scope_entry, _normalize_scope_path)
    other_host = parse_strict_url("https://[::2]:8443/health")
    assert not url_within_scope(
        other_host, scope, _parse_scope_entry, _normalize_scope_path)
