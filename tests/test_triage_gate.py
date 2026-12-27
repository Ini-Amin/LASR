"""Tests for deterministic triage gate, CVSS v3.1 scorer, and chain correlator."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from contextlib import redirect_stdout

import pytest

from lasr.delivery import CompletenessGate, build_delivery, render_markdown
from lasr.redaction import finalize_report_draft
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from lasr.triage_gate import (
    add_triage_parser,
    check_cvss_consistency,
    cmd_triage,
    detect_chain_opportunities,
    evaluate_finding_triage,
    parse_and_score_cvss31,
)

EV_SHA = hashlib.sha256(b"positive observation").hexdigest()
NEG_SHA = hashlib.sha256(b"negative control baseline").hexdigest()
TARGET = "http://127.0.0.1:9"


# ---------------------------------------------------------------------------
# 1. Finding Quality & Noise Gate
# ---------------------------------------------------------------------------


def test_triage_gate_passes_valid_cross_boundary_finding():
    finding = {
        "id": "f-valid",
        "title": "Cross-tenant IDOR on /api/invoices/42",
        "severity": "high",
        "status": "confirmed",
        "verified": True,
        "description": "User A can read User B invoice #42 across tenant boundaries.",
        "evidence": '{"invoice_id": 42, "tenant": "org-b"}',
        "verification_method": "replayed request with two distinct identities",
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": NEG_SHA,
        "caller_privilege": "user",
        "stubbed_components": [],
    }
    res = evaluate_finding_triage(finding)
    assert res["verdict"] == "pass"
    assert res["score"] == 100
    assert res["failed_gates"] == []
    assert res["reasons"] == []
    assert res["remediation_hints"] == []


@pytest.mark.parametrize(
    "finding,expected_gate",
    [
        (
            {
                "title": "Missing Strict-Transport-Security (HSTS) header",
                "severity": "medium",
                "description": "Response lacks the Strict-Transport-Security header.",
                "evidence_sha256": EV_SHA,
                "negative_control_sha256": NEG_SHA,
            },
            "noise_informational_header",
        ),
        (
            {
                "title": "Missing Content-Security-Policy header",
                "severity": "low",
                "description": "Missing CSP header on landing page.",
                "evidence_sha256": EV_SHA,
                "negative_control_sha256": NEG_SHA,
            },
            "noise_informational_header",
        ),
        (
            {
                "title": "Missing X-Frame-Options header",
                "severity": "low",
                "description": "X-Frame-Options header not set.",
                "evidence_sha256": EV_SHA,
                "negative_control_sha256": NEG_SHA,
            },
            "noise_informational_header",
        ),
        (
            {
                "title": "Missing HTTP response header: Strict-Transport-Security",
                "severity": "low",
                "description": "Application does not set Content-Security-Policy either.",
            },
            "noise_informational_header",
        ),
        (
            {
                "title": "Missing DMARC and SPF DNS records",
                "severity": "low",
                "description": "Domain has no DMARC record and missing SPF.",
                "evidence_sha256": EV_SHA,
                "negative_control_sha256": NEG_SHA,
            },
            "noise_dns_record",
        ),
        (
            {
                "title": "SPF DNS hygiene",
                "severity": "info",
                "description": "Domain does not publish an SPF record.",
            },
            "noise_dns_record",
        ),
        (
            {
                "title": "CAA DNS record missing",
                "severity": "info",
                "description": "No CAA record published.",
                "evidence_sha256": EV_SHA,
                "negative_control_sha256": NEG_SHA,
            },
            "noise_dns_record",
        ),
        (
            {
                "title": "Server version banner disclosure",
                "severity": "low",
                "description": "Server header discloses nginx/1.24.0.",
                "evidence_sha256": EV_SHA,
                "negative_control_sha256": NEG_SHA,
            },
            "noise_version_banner",
        ),
        (
            {
                "title": "Session cookie missing HttpOnly flag",
                "severity": "low",
                "description": "Set-Cookie lacks HttpOnly and SameSite attributes.",
                "evidence_sha256": EV_SHA,
                "negative_control_sha256": NEG_SHA,
            },
            "noise_cookie_attribute",
        ),
    ],
)
def test_triage_gate_downgrades_isolated_informational_noise(finding, expected_gate):
    res = evaluate_finding_triage(finding)
    assert res["verdict"] == "downgrade_info"
    assert expected_gate in res["failed_gates"]
    assert "missing_trust_boundary" in res["failed_gates"]
    assert 0 <= res["score"] < 100
    assert res["reasons"]
    assert res["remediation_hints"]


def test_triage_gate_rejects_self_only_and_self_owned_state():
    self_xss = evaluate_finding_triage({
        "title": "Self-XSS in user bio preview",
        "severity": "medium",
        "description": "Requires user to paste payload into devtools console.",
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": NEG_SHA,
    })
    assert self_xss["verdict"] == "reject_noise"
    assert "noise_self_only" in self_xss["failed_gates"]
    assert "missing_trust_boundary" in self_xss["failed_gates"]

    own_state = evaluate_finding_triage({
        "title": "User can update their own profile bio",
        "severity": "medium",
        "description": "Authenticated user modifies own account preferences.",
        "caller_privilege": "user",
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": NEG_SHA,
    })
    assert own_state["verdict"] == "reject_noise"
    assert "missing_trust_boundary" in own_state["failed_gates"]


def test_triage_gate_exempts_chained_or_proven_impact():
    chained_cookie = evaluate_finding_triage({
        "title": "Session cookie missing HttpOnly exploited via stored XSS",
        "severity": "high",
        "status": "confirmed",
        "description": (
            "Stored XSS affecting another user read document.cookie and "
            "exfiltrated the stolen session cookie."
        ),
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": NEG_SHA,
        "chain_id": "chain-1234567890ab",
    })
    assert chained_cookie["verdict"] == "pass"
    assert chained_cookie["score"] == 100


@pytest.mark.parametrize(
    "phrase",
    [
        "This could potentially allow an attacker to access admin records.",
        "This behavior might allow unauthorized cross-tenant reads.",
        "This represents a theoretical privilege escalation path.",
    ],
)
def test_triage_gate_flags_speculative_language_only_when_confirmed(phrase):
    confirmed_finding = {
        "title": "IDOR on /api/orders",
        "severity": "high",
        "status": "confirmed",
        "description": phrase,
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": NEG_SHA,
    }
    res_conf = evaluate_finding_triage(confirmed_finding)
    assert "speculative_language" in res_conf["failed_gates"]
    assert res_conf["verdict"] == "needs_correlation"

    # Confirmed + speculative + missing evidence_sha256 is rejected as noise.
    unbacked = {
        "title": "IDOR on /api/orders",
        "severity": "high",
        "status": "confirmed",
        "description": phrase,
    }
    res_unbacked = evaluate_finding_triage(unbacked)
    assert "speculative_language" in res_unbacked["failed_gates"]
    assert "missing_evidence_sha256" in res_unbacked["failed_gates"]
    assert res_unbacked["verdict"] == "reject_noise"

    # Held / unverified hypothesis is allowed to note potential impact.
    held_finding = {
        "title": "IDOR on /api/orders",
        "severity": "high",
        "status": "held",
        "verified": False,
        "description": phrase,
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": NEG_SHA,
    }
    res_held = evaluate_finding_triage(held_finding)
    assert "speculative_language" not in res_held["failed_gates"]
    assert res_held["verdict"] == "pass"


def test_triage_gate_receipt_and_control_checks():
    missing_neg = evaluate_finding_triage({
        "title": "SQL injection in search endpoint",
        "severity": "high",
        "status": "confirmed",
        "description": "Unauthenticated SQL injection on /api/search.",
        "evidence_sha256": EV_SHA,
    })
    assert missing_neg["verdict"] == "needs_correlation"
    assert "missing_negative_control_sha256" in missing_neg["failed_gates"]

    same_neg = evaluate_finding_triage({
        "title": "SQL injection in search endpoint",
        "severity": "high",
        "status": "confirmed",
        "description": "Unauthenticated SQL injection on /api/search.",
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": EV_SHA,
    })
    assert "missing_negative_control_sha256" in same_neg["failed_gates"]

    shortcut = evaluate_finding_triage({
        "title": "Admin export access",
        "severity": "high",
        "status": "held",
        "description": "Reads cross-tenant export file.",
        "evidence_sha256": EV_SHA,
        "negative_control_sha256": NEG_SHA,
        "caller_privilege": "cdp",
        "stubbed_components": ["auth_middleware"],
    })
    assert "shortcut_privilege" in shortcut["failed_gates"]
    assert "stubbed_components" in shortcut["failed_gates"]
    assert shortcut["verdict"] == "needs_correlation"


# ---------------------------------------------------------------------------
# 2. Exact CVSS v3.1 Base Score Calculator & Consistency Checker
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vector,expected_score,expected_severity,expected_scope_changed",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical", False),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "Medium", True),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None", False),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0, "None", True),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium", True),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical", True),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "Medium", False),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "Low", False),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", 4.9, "Medium", False),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N", 6.8, "Medium", True),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6, "High", True),
    ],
)
def test_cvss31_reference_vectors(
    vector, expected_score, expected_severity, expected_scope_changed
):
    result = parse_and_score_cvss31(vector)
    assert result["vector"] == vector
    assert result["version"] == "3.1"
    assert result["base_score"] == expected_score
    assert result["severity"] == expected_severity
    assert result["scope_changed"] is expected_scope_changed


@pytest.mark.parametrize(
    "bad_vector",
    [
        "",
        "   ",
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F",  # extra metric
        "CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H",  # wrong order
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # invalid value
        "CVSS:3.1/av:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # lowercase
        " CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # leading whitespace
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",  # trailing slash
        "CVSS:3.1/AVN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # missing colon
    ],
)
def test_cvss31_rejects_invalid_vectors(bad_vector):
    with pytest.raises(ValueError):
        parse_and_score_cvss31(bad_vector)


def test_cvss31_consistency_checker():
    mismatches = check_cvss_consistency(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        {
            "title": "Reflected XSS in /search",
            "severity": "critical",
            "caller_privilege": "user",
            "description": "Authenticated-only reflected XSS at https://app.test/search",
        },
    )
    joined = "\n".join(mismatches)
    assert "PR:N" in joined
    assert "UI:N" in joined
    assert "S:U" in joined
    assert "severity" in joined

    clean = check_cvss_consistency(
        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
        {
            "title": "Reflected XSS in /search",
            "severity": "medium",
            "caller_privilege": "user",
            "description": "Authenticated reflected XSS at https://app.test/search",
        },
    )
    assert clean == []


# ---------------------------------------------------------------------------
# 3. Deterministic Multi-Finding Risk Correlator
# ---------------------------------------------------------------------------


def _assert_candidate_shape(entry: dict) -> None:
    assert set(entry) == {
        "chain_id",
        "pattern",
        "primitives",
        "priority",
        "verification_step",
        "supporting_event_ids",
        "status",
    }
    assert entry["chain_id"].startswith("chain-")
    assert entry["priority"] in {"high", "medium"}
    assert entry["status"] == "candidate"
    assert isinstance(entry["primitives"], list) and len(entry["primitives"]) == 2
    assert len(entry["supporting_event_ids"]) == 2
    assert len(set(entry["supporting_event_ids"])) == 2
    assert entry["verification_step"]


def test_correlator_detects_all_six_patterns_without_mutating_store():
    store = EventStore(":memory:")
    run_id = "corr-1"

    # 1. Redirect behavior + OAuth callback route
    ev_redir = store.append("hunt.finding", {
        "run_id": run_id, "id": "f-redir",
        "title": "Open redirect on login next parameter",
        "description": "GET https://auth.app.test/login?next=https://evil.test returns 302",
        "severity": "low", "status": "confirmed",
    })
    ev_oauth = store.append("hunt.fact", {
        "run_id": run_id, "id": "fact-oauth",
        "text": "OAuth callback route accepts redirect_uri",
        "endpoint": "https://auth.app.test/oauth/callback",
    })

    # 2. Permissive CORS + authenticated API endpoint
    ev_cors = store.append("hunt.tool_result", {
        "run_id": run_id, "tool": "http_request", "status": "ok",
        "result": {
            "url": "https://api.app.test/v1/profile",
            "status": 200,
            "headers": {
                "Access-Control-Allow-Origin": "https://evil.test",
                "Access-Control-Allow-Credentials": "true",
            },
            "body": "{}",
        },
    })
    ev_api = store.append("hunt.fact", {
        "run_id": run_id, "id": "fact-api",
        "text": "Authenticated API endpoint returns account profile",
        "endpoint": "https://api.app.test/v1/profile",
        "identity": "alice",
    })

    # 3. Client-side reflection + missing CSRF token
    ev_refl = store.append("hunt.finding", {
        "run_id": run_id, "id": "f-refl",
        "title": "Self-XSS client-side reflection in bio",
        "description": "Reflects unescaped input on https://portal.app.test/bio",
        "severity": "low", "status": "held",
    })
    ev_csrf = store.append("hunt.fact", {
        "run_id": run_id, "id": "fact-csrf",
        "text": "POST form missing anti-CSRF token on profile update",
        "endpoint": "https://portal.app.test/bio/update",
    })

    # 4. Identifier disclosure + access-controlled route
    ev_id = store.append("hunt.fact", {
        "run_id": run_id, "id": "fact-id",
        "text": "Public directory exposes sequential user_id values",
        "endpoint": "https://billing.app.test/directory",
    })
    ev_authz = store.append("hunt.tool_result", {
        "run_id": run_id, "tool": "http_request", "status": "ok",
        "result": {
            "url": "https://billing.app.test/api/invoices/101",
            "status": 403,
            "headers": {},
            "body": "Forbidden",
        },
    })

    # 5. Header reflection + cached dynamic response
    ev_hdr = store.append("hunt.finding", {
        "run_id": run_id, "id": "f-hdr",
        "title": "X-Forwarded-Host header reflection",
        "description": "https://web.app.test/home reflects X-Forwarded-Host in script src",
        "severity": "low", "status": "held",
    })
    ev_cache = store.append("hunt.tool_result", {
        "run_id": run_id, "tool": "http_request", "status": "ok",
        "result": {
            "url": "https://web.app.test/home",
            "status": 200,
            "headers": {
                "Content-Type": "text/html",
                "X-Cache": "HIT",
                "Cache-Control": "public, max-age=300",
            },
            "body": "<html>home</html>",
        },
    })

    # 6. Outbound URL parameter + internal host reference
    ev_ssrf_param = store.append("hunt.fact", {
        "run_id": run_id, "id": "fact-ssrf",
        "text": "Webhook preview endpoint accepts callback_url parameter",
        "endpoint": "https://hooks.app.test/api/preview?callback_url=https://x.test",
    })
    ev_internal = store.append("hunt.tool_result", {
        "run_id": run_id, "tool": "http_request", "status": "ok",
        "result": {
            "url": "https://hooks.app.test/static/app.js",
            "status": 200,
            "headers": {"Content-Type": "application/javascript"},
            "body": "const META = 'http://169.254.169.254/latest/meta-data/';",
        },
    })

    # Noise/unrelated run event must not bleed into corr-1.
    store.append("hunt.fact", {
        "run_id": "other-run", "id": "fact-other",
        "text": "OAuth callback at https://other.test/oauth/callback",
    })

    seq_before = store.max_seq()
    chains = detect_chain_opportunities(store, run_id)
    assert store.max_seq() == seq_before  # strictly read-only

    for entry in chains:
        _assert_candidate_shape(entry)

    by_pattern = {entry["pattern"]: entry for entry in chains}
    assert {
        "oauth_redirect_token_theft",
        "cors_authenticated_api_leak",
        "reflection_missing_csrf_chain",
        "identifier_disclosure_access_control",
        "header_reflection_cache_poisoning",
        "outbound_url_ssrf_internal_host",
    }.issubset(by_pattern)

    assert set(by_pattern["oauth_redirect_token_theft"]["supporting_event_ids"]) == {
        ev_redir.event_id, ev_oauth.event_id,
    }
    assert set(by_pattern["cors_authenticated_api_leak"]["supporting_event_ids"]) == {
        ev_cors.event_id, ev_api.event_id,
    }
    assert by_pattern["cors_authenticated_api_leak"]["priority"] == "high"
    assert set(by_pattern["reflection_missing_csrf_chain"]["supporting_event_ids"]) == {
        ev_refl.event_id, ev_csrf.event_id,
    }
    assert set(by_pattern["identifier_disclosure_access_control"]["supporting_event_ids"]) == {
        ev_id.event_id, ev_authz.event_id,
    }
    assert set(by_pattern["header_reflection_cache_poisoning"]["supporting_event_ids"]) == {
        ev_hdr.event_id, ev_cache.event_id,
    }
    assert set(by_pattern["outbound_url_ssrf_internal_host"]["supporting_event_ids"]) == {
        ev_ssrf_param.event_id, ev_internal.event_id,
    }

    # Determinism check
    assert chains == detect_chain_opportunities(store, run_id)
    store.close()


def test_correlator_ignores_loopback_target_url_and_unrelated_hosts():
    store = EventStore(":memory:")
    store.append("hunt.tool_result", {
        "run_id": "r-loop", "tool": "http_request", "status": "ok",
        "result": {
            "url": "http://127.0.0.1:8766/?url=https://example.test",
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": '{"ok": true}',
        },
    })
    store.append("hunt.tool_result", {
        "run_id": "r-loop", "tool": "http_request", "status": "ok",
        "result": {
            "url": "http://127.0.0.1:8766/health",
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": '{"status": "healthy"}',
        },
    })
    # Unrelated hosts must not pair for OAuth + redirect.
    store.append("hunt.finding", {
        "run_id": "r-loop", "id": "f1",
        "title": "Open redirect on alpha",
        "description": "https://alpha.example/login?next=x",
    })
    store.append("hunt.fact", {
        "run_id": "r-loop", "id": "f2",
        "text": "OAuth callback on beta",
        "endpoint": "https://beta.other/oauth/callback",
    })
    assert detect_chain_opportunities(store, "r-loop") == []
    store.close()


# ---------------------------------------------------------------------------
# 4. CLI Helper & Delivery Integration
# ---------------------------------------------------------------------------


def test_cli_triage_helper_cvss_and_db(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    parser = argparse.ArgumentParser(prog="lasr")
    sub = parser.add_subparsers(dest="command", required=True)
    add_triage_parser(sub)

    # Pure CVSS scoring without creating lasr.db
    args = parser.parse_args([
        "triage", "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "--json"
    ])
    buf = io.StringIO()
    with redirect_stdout(buf):
        cmd_triage(args)
    cvss_out = json.loads(buf.getvalue())
    assert cvss_out["cvss"]["base_score"] == 9.8
    assert cvss_out["cvss"]["severity"] == "Critical"
    assert not (tmp_path / "lasr.db").exists()

    # Invalid CVSS exits cleanly with code 2
    bad_args = parser.parse_args(["triage", "--cvss", "CVSS:3.0/BAD"])
    with pytest.raises(SystemExit) as exc_info:
        cmd_triage(bad_args)
    assert exc_info.value.code == 2

    # Full DB audit + chain correlation + redaction
    db_path = tmp_path / "audit.db"
    store = EventStore(db_path)
    store.append("hunt.started", {"run_id": "r-cli", "goal": "audit", "target": TARGET})
    store.append("hunt.finding", {
        "run_id": "r-cli", "id": "f1",
        "title": "Missing HSTS header Authorization: Bearer supersecrettoken1234",
        "severity": "medium", "status": "confirmed",
        "description": "Strict-Transport-Security missing on https://app.test/",
    })
    store.append("hunt.fact", {
        "run_id": "r-cli", "id": "fact1",
        "text": "OAuth callback at https://app.test/oauth/callback",
    })
    store.append("hunt.fact", {
        "run_id": "r-cli", "id": "fact2",
        "text": "Open redirect on https://app.test/login?next=https://evil.test",
    })
    store.close()

    db_args = parser.parse_args([
        "triage", "--db", str(db_path), "--run-id", "r-cli", "--json"
    ])
    db_buf = io.StringIO()
    with redirect_stdout(db_buf):
        cmd_triage(db_args)
    payload = json.loads(db_buf.getvalue())
    assert payload["run_id"] == "r-cli"
    assert payload["triage_audit"]["total"] == 1
    assert payload["triage_audit"]["verdicts"]["downgrade_info"] == 1
    assert payload["triage_audit"]["confirmed_flagged"] == 1
    assert len(payload["chain_opportunities"]) == 1
    assert payload["chain_opportunities"][0]["pattern"] == "oauth_redirect_token_theft"
    assert "supersecrettoken1234" not in db_buf.getvalue()

    # Text mode smoke test
    text_args = parser.parse_args(["triage", "--db", str(db_path), "--run-id", "r-cli"])
    text_buf = io.StringIO()
    with redirect_stdout(text_buf):
        cmd_triage(text_args)
    assert "Findings audited: 1" in text_buf.getvalue()
    assert "Chain candidates: 1" in text_buf.getvalue()


def test_build_delivery_includes_triage_audit_and_chain_opportunities(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="r1", workspace=tmp_path / "ws",
                         scope=HuntScope.build(TARGET))
    store.append("hunt.started", {
        "run_id": "r1", "goal": "test triage integration",
        "target": TARGET, "scope": ["127.0.0.1:9"],
    })
    digest = store.put_evidence(b"SQL syntax error near quote", "text/plain",
                                run_id="r1", tool="http_request", tool_call_id="c1")
    store.put_evidence(b"baseline", "text/plain", run_id="r1",
                       tool="http_request", tool_call_id="c-base")
    baseline = hashlib.sha256(b"baseline").hexdigest()
    res = tools.execute("record_finding", {
        "title": "SQL injection in /api/items",
        "severity": "high",
        "verified": True,
        "description": "Unauthenticated SQL injection on /api/items.",
        "evidence": "SQL syntax error near quote",
        "verification_method": "replayed payload with baseline control",
        "evidence_sha256": digest,
        "evidence_quote": "SQL syntax error near quote",
        "caller_privilege": "anonymous",
        "upstream_verified": True,
        "stubbed_components": [],
        "negative_control_sha256": baseline,
    }, {"role": "worker", "intent_id": "i1"})
    assert res["status"] == "confirmed", res

    # Also record a held low-signal informational item and two chainable facts.
    tools.execute("record_finding", {
        "title": "Missing HSTS header",
        "severity": "low",
        "description": "Strict-Transport-Security header not set.",
    }, {"role": "worker", "intent_id": "i2"})
    store.append("hunt.fact", {
        "run_id": "r1", "id": "fc1",
        "text": "Permissive CORS Access-Control-Allow-Origin: * on https://app.test/api/user",
    })
    store.append("hunt.fact", {
        "run_id": "r1", "id": "fc2",
        "text": "Authenticated API endpoint https://app.test/api/user requires bearer token",
    })

    delivery = build_delivery(store, "r1")
    assert "triage_audit" in delivery
    assert "chain_opportunities" in delivery
    assert delivery["triage_audit"]["total"] == 2
    assert delivery["triage_audit"]["verdicts"]["pass"] == 1
    assert delivery["triage_audit"]["verdicts"]["downgrade_info"] == 1
    assert delivery["triage_audit"]["confirmed_flagged"] == 0
    assert len(delivery["chain_opportunities"]) == 1
    assert delivery["chain_opportunities"][0]["pattern"] == "cors_authenticated_api_leak"
    assert delivery["chain_opportunities"][0]["status"] == "candidate"

    gate_result = CompletenessGate(store).check(delivery)
    assert gate_result.passed, gate_result.errors
    assert render_markdown(delivery)
    assert finalize_report_draft(delivery).verify_output()
    store.close()
