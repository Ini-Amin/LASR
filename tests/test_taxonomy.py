"""Hermetic tests for deterministic OWASP Top 10 / CWE / WSTG mapping."""
from __future__ import annotations

import hashlib

from lasr.taxonomy import (classify_finding, classify_test_class,
                           classify_text)
from lasr.tools import HuntScope, ToolExecutor
from lasr.store import EventStore

TARGET = "http://127.0.0.1:9"
BASELINE = hashlib.sha256(b"baseline").hexdigest()


def _ids(items):
    return [item["id"] for item in items]


def test_sqli_maps_to_injection_cwe89_wstg():
    out = classify_text("SQL injection in POST /rest/user/login allows auth bypass")
    assert out["owasp"][0]["id"] == "A03"
    assert out["owasp"][0]["name"] == "Injection"
    assert "CWE-89" in _ids(out["cwe"])
    assert "WSTG-INPV-05" in out["wstg"]


def test_xss_ssrf_idor_and_misconfig_mapping():
    xss = classify_text("Reflected XSS on search query parameter")
    assert _ids(xss["owasp"]) == ["A03"]
    assert "CWE-79" in _ids(xss["cwe"])
    assert "WSTG-INPV-01" in xss["wstg"]

    ssrf = classify_text("SSRF via image fetch URL parameter")
    assert _ids(ssrf["owasp"]) == ["A10"]
    assert "CWE-918" in _ids(ssrf["cwe"])

    idor = classify_text("IDOR: user can read another tenant's invoice")
    assert "A01" in _ids(idor["owasp"])
    assert "CWE-639" in _ids(idor["cwe"])

    cors = classify_text("CORS misconfiguration reflects any origin with credentials")
    assert "A05" in _ids(cors["owasp"])
    assert "CWE-942" in _ids(cors["cwe"])


def test_auth_jwt_business_logic_and_unknown_text():
    auth = classify_text("JWT signature verification bypass with alg none")
    assert "A07" in _ids(auth["owasp"])
    assert "CWE-347" in _ids(auth["cwe"])

    biz = classify_text("Race condition allows coupon price manipulation")
    assert "A04" in _ids(biz["owasp"])
    assert "CWE-362" in _ids(biz["cwe"])

    unknown = classify_text("hello world")
    assert unknown == {"owasp": [], "cwe": [], "wstg": []}


def test_classify_test_class_and_finding_union():
    injection = classify_test_class("injection")
    assert "A03" in _ids(injection["owasp"])
    assert "CWE-89" in _ids(injection["cwe"])
    assert classify_test_class("other")["owasp"] == []

    found = classify_finding({
        "title": "Unauthenticated admin config exposure",
        "description": "GET /rest/admin/application-configuration returns JSON",
        "category": "access_control",
    })
    assert "A01" in _ids(found["owasp"])
    assert {"CWE-285", "CWE-200"} & set(_ids(found["cwe"]))


def test_record_finding_attaches_taxonomy_and_delivery_keeps_it(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="r1", workspace=tmp_path / "ws",
                         scope=HuntScope.build(TARGET))
    digest = store.put_evidence(b"sql syntax error near quote", "text/plain",
                                run_id="r1", tool="http_request",
                                tool_call_id="c1")
    store.put_evidence(b"baseline", "text/plain", run_id="r1",
                       tool="http_request", tool_call_id="c-base")
    result = tools.execute("record_finding", {
        "title": "SQL injection in login",
        "severity": "critical",
        "verified": True,
        "evidence": "sql syntax error near quote",
        "verification_method": "replayed payload with negative control",
        "evidence_sha256": digest,
        "evidence_quote": "sql syntax error near quote",
        "caller_privilege": "anonymous",
        "upstream_verified": True,
        "stubbed_components": [],
        "negative_control_sha256": BASELINE,
    }, {"role": "worker", "intent_id": "i1"})
    assert result["status"] == "confirmed", result
    event = next(e for e in store.list_events(limit=100)
                 if e.event_type == "hunt.finding")
    assert event.payload["owasp_top10"][0]["id"] == "A03"
    assert "CWE-89" in _ids(event.payload["cwe"])

    from lasr.delivery import build_delivery, render_markdown
    delivery = build_delivery(store, "r1")
    finding = delivery["findings"][0]
    assert finding["owasp_top10"][0]["id"] == "A03"
    assert "CWE-89" in _ids(finding["cwe"])
    md = render_markdown(delivery)
    assert "OWASP Top 10: A03:2021 Injection" in md
    assert "CWE-89" in md
    store.close()


def test_delivery_backfills_taxonomy_for_legacy_findings(tmp_path):
    store = EventStore(tmp_path / "legacy.db")
    store.append("hunt.started", {
        "run_id": "r-old", "goal": "audit", "target": TARGET,
        "scope": ["127.0.0.1"]})
    store.append("hunt.finding", {
        "run_id": "r-old", "id": "f1",
        "title": "Reflected XSS in search parameter",
        "severity": "medium", "status": "confirmed",
        "description": "Unsanitized query reflection",
        "evidence": "<script>alert(1)</script>",
        "verification_method": "browser check", "verified": True,
    })
    from lasr.delivery import build_delivery
    delivery = build_delivery(store, "r-old")
    finding = delivery["findings"][0]
    assert finding["owasp_top10"][0]["id"] == "A03"
    assert "CWE-79" in _ids(finding["cwe"])
    assert "WSTG-INPV-01" in finding["wstg"]
    store.close()
