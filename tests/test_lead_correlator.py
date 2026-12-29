"""Unit tests for offline LASR lead, finding, and surface correlation."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import pytest

from lasr.harness import HarnessAdapter
from lasr.lead_correlator import (
    CORRELATION_RULES,
    LeadCorrelationError,
    add_lead_correlator_parser,
    cmd_correlate_leads,
    correlate_run_signals,
    correlate_store_run,
    normalize_run_signals,
)
from lasr.secret_hygiene import (
    register_runtime_secrets,
    unregister_runtime_secrets,
)
from lasr.store import EventStore

_SIGNAL_KEYS = {
    "signal_id",
    "source",
    "tags",
    "title",
    "summary",
    "evidence_ref",
    "intent_id",
    "host",
    "path",
}
_RECOMMENDED_INTENT_KEYS = {
    "title",
    "objective",
    "priority",
    "rule_id",
    "linked_signals",
    "suggested_tools",
    "rationale",
}
_TOP_LEVEL_KEYS = {
    "run_id",
    "target",
    "signal_count",
    "correlation_count",
    "correlations",
    "unexplored_leads", "ranked_expansions",
    "recommended_intents",
    "summary",
}


def _base_run(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "run_id": "run-test-1",
        "target": "https://app.example.test",
        "scope": ["app.example.test", "*.example.test"],
        "leads": [],
        "findings": [],
        "intents": [],
        "measured_coverage": [],
        "self_reported_coverage": [],
        "blockers_summary": {
            "blocked_intents": 0,
            "total_blockers": 0,
            "unique_blockers": [],
            "by_intent": [],
        },
    }
    data.update(overrides)
    return data


def _packet(run_id: str, intent_id: str, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": "0.1.0",
        "run_id": run_id,
        "intent_id": intent_id,
        "idempotency_key": f"task-{run_id}-{intent_id}-key",
        "target": "https://app.example.test",
        "scope": ["app.example.test", "api.example.test"],
        "objective": f"Audit objective for {intent_id}",
        "constraints": ["authorized offline test"],
        "budget": {"tool_calls": 10, "minutes": 10, "tokens": 1000},
        "evidence_required": ["response", "negative_control"],
        "lease_seconds": 60,
    }
    data.update(overrides)
    return data


def _result(run_id: str, intent_id: str, **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": "0.1.0",
        "run_id": run_id,
        "intent_id": intent_id,
        "idempotency_key": f"res-{run_id}-{intent_id}-key",
        "status": "held",
        "summary": "Initial observation recorded",
        "evidence_refs": [],
        "negative_control_ref": None,
        "coverage_delta": [],
        "blockers": ["requires follow-up verification"],
        "leads": [],
        "next_intent": None,
        "usage": {"tool_calls": 1, "minutes": 1, "tokens": 50},
    }
    data.update(overrides)
    return data


# ---------------------------------------------------------------------------
# Negative controls & validation
# ---------------------------------------------------------------------------


def test_empty_run_produces_zero_correlations() -> None:
    report = correlate_run_signals(_base_run())
    assert set(report.keys()) == _TOP_LEVEL_KEYS
    assert report["run_id"] == "run-test-1"
    assert report["target"] == "https://app.example.test"
    assert report["signal_count"] == 0
    assert report["correlation_count"] == 0
    assert report["correlations"] == []
    assert report["unexplored_leads"] == []
    assert report["recommended_intents"] == []
    assert report["summary"]["rules_triggered"] == []
    json.dumps(report)


def test_unrelated_benign_run_produces_zero_correlations() -> None:
    run = _base_run(
        measured_coverage=[
            {
                "intent_id": "i-health",
                "method": "GET",
                "host": "app.example.test",
                "path": "/health",
                "http_status": 200,
            },
            {
                "intent_id": "i-health",
                "method": "GET",
                "host": "app.example.test",
                "path": "/robots.txt",
                "http_status": 200,
            },
        ],
        leads=[
            {
                "intent_id": "i-health",
                "intent_status": "done",
                "intent_outcome": "rejected",
                "title": "Strict response headers verified",
                "summary": (
                    "CORS strictly restricted to app.example.test; "
                    "Cache-Control: private, no-store returned on /health."
                ),
            },
            {
                "intent_id": "i-health",
                "intent_status": "done",
                "intent_outcome": "rejected",
                "title": "postMessage listener properly validates exact event.origin",
                "summary": "Only exact allowlisted origin accepted on widget frame.",
            },
        ],
        intents=[
            {
                "intent_id": "i-health",
                "status": "done",
                "outcome": "rejected",
                "result": {"summary": "Baseline health endpoints verified cleanly."},
                "blockers": [],
            }
        ],
    )
    report = correlate_run_signals(run)
    assert report["signal_count"] >= 4
    assert report["correlation_count"] == 0
    assert report["correlations"] == []
    assert report["unexplored_leads"] == []
    assert report["recommended_intents"] == []


def test_single_side_signal_never_self_correlates() -> None:
    run = _base_run(
        leads=[
            {
                "intent_id": "i-1",
                "intent_status": "done",
                "intent_outcome": "rejected",
                "title": "CORS wildcard on https://api.example.test/v1/public",
                "summary": "Access-Control-Allow-Origin: * observed without cache telemetry.",
            }
        ],
    )
    report = correlate_run_signals(run)
    assert report["signal_count"] == 1
    assert report["correlation_count"] == 0


def test_cross_host_isolation_prevents_false_positive_cache_correlation() -> None:
    run = _base_run(
        leads=[
            {
                "intent_id": "i-cors",
                "title": "Reflected CORS origin on api host",
                "summary": (
                    "https://api.example.test/v1/profile reflects Origin header "
                    "with Access-Control-Allow-Credentials: true"
                ),
            },
            {
                "intent_id": "i-cache",
                "title": "Static CDN edge cache hit",
                "summary": (
                    "https://cdn.example.test/assets/main.js returns "
                    "X-Cache: HIT and Cache-Control: public, s-maxage=3600"
                ),
            },
        ]
    )
    report = correlate_run_signals(run)
    assert report["correlation_count"] == 0


def test_validation_errors_raise_lead_correlation_error() -> None:
    with pytest.raises(LeadCorrelationError):
        correlate_run_signals("not-a-mapping")  # type: ignore[arg-type]
    with pytest.raises(LeadCorrelationError):
        correlate_run_signals(_base_run(), coverage_data="bad")  # type: ignore[arg-type]
    with pytest.raises(LeadCorrelationError):
        correlate_store_run(None, "   ")


# ---------------------------------------------------------------------------
# Table-driven correlation rule triggers (all 8 core + 2 complementary rules)
# ---------------------------------------------------------------------------


def test_rule_matrix_has_at_least_eight_rules() -> None:
    assert len(CORRELATION_RULES) >= 8
    ids = {r.rule_id for r in CORRELATION_RULES}
    expected = {
        "cors_plus_shared_cache",
        "client_path_plus_sensitive_api",
        "csrf_hygiene_plus_cookie_state_change",
        "postmessage_plus_dom_sink",
        "graphql_surface_plus_auth_boundary",
        "oauth_redirect_plus_token_surface",
        "unkeyed_header_plus_shared_cache",
        "workflow_state_plus_concurrency",
    }
    assert expected.issubset(ids)


@pytest.mark.parametrize(
    ("expected_rule", "run_overrides"),
    [
        (
            "cors_plus_shared_cache",
            {
                "leads": [
                    {
                        "intent_id": "i-1",
                        "title": "Permissive CORS origin reflection",
                        "summary": (
                            "https://api.example.test/v1/me reflects arbitrary "
                            "Origin with Access-Control-Allow-Credentials: true"
                        ),
                    },
                    {
                        "intent_id": "i-2",
                        "title": "Shared edge cache telemetry",
                        "summary": (
                            "https://api.example.test/v1/me returns "
                            "CF-Cache-Status: HIT and Age: 45 without Vary header"
                        ),
                    },
                ],
            },
        ),
        (
            "client_path_plus_sensitive_api",
            {
                "leads": [
                    {
                        "intent_id": "i-spa",
                        "title": "Dynamic client fetch path template (CSPT)",
                        "summary": (
                            "Frontend calls fetch(`/api/v1/items/${routeParam}`) "
                            "without segment encoding on https://app.example.test/app"
                        ),
                    }
                ],
                "measured_coverage": [
                    {
                        "intent_id": "i-api",
                        "method": "DELETE",
                        "host": "api.example.test",
                        "path": "/api/v1/admin/users/42",
                        "http_status": 200,
                    }
                ],
            },
        ),
        (
            "csrf_hygiene_plus_cookie_state_change",
            {
                "leads": [
                    {
                        "intent_id": "i-csrf",
                        "title": "Session cookie missing SameSite and CSRF check",
                        "summary": (
                            "https://app.example.test sets session cookie with "
                            "SameSite=None and no anti-CSRF token check"
                        ),
                    }
                ],
                "measured_coverage": [
                    {
                        "intent_id": "i-acct",
                        "method": "POST",
                        "host": "app.example.test",
                        "path": "/api/account/email",
                        "http_status": 200,
                        "identity_label": "user_a",
                        "auth_fingerprints": {"cookie": "fp:sess01"},
                    }
                ],
            },
        ),
        (
            "postmessage_plus_dom_sink",
            {
                "leads": [
                    {
                        "intent_id": "i-pm",
                        "title": "postMessage missing origin check",
                        "summary": (
                            "window.addEventListener('message', fn) lacks "
                            "event.origin validation in embed widget"
                        ),
                    },
                    {
                        "intent_id": "i-dom",
                        "title": "Unsafe DOM sink in widget renderer",
                        "summary": "Message data is written directly to element.innerHTML",
                    },
                ],
            },
        ),
        (
            "graphql_surface_plus_auth_boundary",
            {
                "leads": [
                    {
                        "intent_id": "i-gql",
                        "title": "GraphQL introspection and array batching enabled",
                        "summary": (
                            "graphql_introspection_enabled and "
                            "graphql_array_batching_enabled on https://api.example.test/graphql"
                        ),
                    }
                ],
                "measured_coverage": [
                    {
                        "intent_id": "i-gql",
                        "method": "POST",
                        "host": "api.example.test",
                        "path": "/graphql",
                        "http_status": 200,
                        "identity_label": "tenant_a",
                    },
                    {
                        "intent_id": "i-gql",
                        "method": "POST",
                        "host": "api.example.test",
                        "path": "/graphql",
                        "http_status": 200,
                        "identity_label": "tenant_b",
                    },
                ],
            },
        ),
        (
            "oauth_redirect_plus_token_surface",
            {
                "leads": [
                    {
                        "intent_id": "i-oauth",
                        "title": "Loose OAuth redirect_uri prefix validation",
                        "summary": (
                            "https://auth.example.test/oauth/authorize accepts "
                            "weak redirect_uri prefix and missing PKCE"
                        ),
                    }
                ],
                "measured_coverage": [
                    {
                        "intent_id": "i-tok",
                        "method": "POST",
                        "host": "auth.example.test",
                        "path": "/oauth/token",
                        "http_status": 200,
                    }
                ],
            },
        ),
        (
            "unkeyed_header_plus_shared_cache",
            {
                "leads": [
                    {
                        "intent_id": "i-hdr",
                        "title": "Reflected X-Forwarded-Host header",
                        "summary": (
                            "X-Forwarded-Host reflected in canonical URL on "
                            "https://shop.example.test/catalog"
                        ),
                    },
                    {
                        "intent_id": "i-cache",
                        "title": "Public reverse proxy cache observed",
                        "summary": (
                            "https://shop.example.test/catalog returned "
                            "X-Cache: HIT and Cache-Control: public, s-maxage=300"
                        ),
                    },
                ],
            },
        ),
        (
            "workflow_state_plus_concurrency",
            {
                "measured_coverage": [
                    {
                        "intent_id": "i-wf",
                        "method": "POST",
                        "host": "shop.example.test",
                        "path": "/api/v1/coupons/redeem",
                        "http_status": 200,
                        "identity_label": "buyer_1",
                    }
                ],
                "leads": [
                    {
                        "intent_id": "i-race",
                        "title": "Missing idempotency key on coupon redemption",
                        "summary": (
                            "No idempotency check observed on https://shop.example.test/api/v1/coupons/redeem; "
                            "parallel requests may trigger race condition"
                        ),
                    }
                ],
            },
        ),
        (
            "ssrf_surface_plus_internal_metadata",
            {
                "leads": [
                    {
                        "intent_id": "i-ssrf",
                        "title": "Webhook callback server-side request fetcher",
                        "summary": "Endpoint performs outbound fetch for arbitrary webhook callback URL",
                    },
                    {
                        "intent_id": "i-meta",
                        "title": "Cloud instance metadata host referenced in error trace",
                        "summary": "Egress hint referencing 169.254.169.254 instance metadata boundary",
                    },
                ],
            },
        ),
        (
            "auth_hygiene_plus_privileged_surface",
            {
                "leads": [
                    {
                        "intent_id": "i-jwt",
                        "title": "JWT signature verification hygiene issue",
                        "summary": "Weak JWT algorithm confusion / alg=none acceptance suspected",
                    }
                ],
                "measured_coverage": [
                    {
                        "intent_id": "i-adm",
                        "method": "GET",
                        "host": "api.example.test",
                        "path": "/api/v1/admin/audit",
                        "http_status": 200,
                    }
                ],
            },
        ),
    ],
)
def test_individual_correlation_rules_trigger(
    expected_rule: str,
    run_overrides: dict[str, Any],
) -> None:
    report = correlate_run_signals(_base_run(**run_overrides))
    triggered = [c["rule_id"] for c in report["correlations"]]
    assert expected_rule in triggered
    assert report["correlation_count"] == len(report["correlations"])
    matching = [c for c in report["correlations"] if c["rule_id"] == expected_rule]
    assert len(matching) == 1
    corr = matching[0]
    assert len(corr["linked_signals"]) >= 2
    assert corr["recommendation"]
    assert corr["suggested_tools"]

    rec_by_rule = {
        item["rule_id"]: item for item in report["recommended_intents"]
    }
    assert expected_rule in rec_by_rule
    assert set(rec_by_rule[expected_rule].keys()) == _RECOMMENDED_INTENT_KEYS


def test_bearer_only_endpoint_does_not_trigger_cookie_csrf() -> None:
    run = _base_run(
        leads=[
            {
                "intent_id": "i-csrf",
                "title": "Missing anti-CSRF token header",
                "summary": "No CSRF token required on https://api.example.test/v1/items",
            }
        ],
        measured_coverage=[
            {
                "intent_id": "i-api",
                "method": "POST",
                "host": "api.example.test",
                "path": "/v1/items",
                "http_status": 201,
                "auth_fingerprints": {"authorization": "fp:bearer999"},
            }
        ],
    )
    report = correlate_run_signals(run)
    assert "csrf_hygiene_plus_cookie_state_change" not in [
        c["rule_id"] for c in report["correlations"]
    ]


def test_multi_host_separates_same_host_correlations() -> None:
    run = _base_run(
        leads=[
            {
                "intent_id": "i-1",
                "title": "CORS wildcard on api1",
                "summary": "https://api1.example.test/v1/info sends Access-Control-Allow-Origin: *",
            },
            {
                "intent_id": "i-2",
                "title": "Cache hit on api1",
                "summary": "https://api1.example.test/v1/info sends X-Cache: HIT",
            },
            {
                "intent_id": "i-3",
                "title": "CORS wildcard on api2",
                "summary": "https://api2.example.test/v1/info sends Access-Control-Allow-Origin: *",
            },
            {
                "intent_id": "i-4",
                "title": "Cache hit on api2",
                "summary": "https://api2.example.test/v1/info sends CF-Cache-Status: HIT",
            },
        ]
    )
    report = correlate_run_signals(run)
    cors_matches = [
        c for c in report["correlations"] if c["rule_id"] == "cors_plus_shared_cache"
    ]
    assert [c["host"] for c in cors_matches] == [
        "api1.example.test",
        "api2.example.test",
    ]


# ---------------------------------------------------------------------------
# Signal normalization, unexplored leads, determinism, and redaction
# ---------------------------------------------------------------------------


def test_normalize_signals_covers_all_sources_and_schema() -> None:
    sha = "a" * 64
    run = _base_run(
        leads=[
            {
                "intent_id": "i-1",
                "title": "CORS origin reflection",
                "summary": "Reflected Origin on https://api.example.test/v1/me",
                "evidence_ref": sha,
            }
        ],
        findings=[
            {
                "finding_id": "f-1",
                "intent_id": "i-confirmed",
                "title": "Confirmed XSS sink",
                "status": "confirmed",
                "description": "innerHTML DOM sink confirmed",
            },
            {
                "finding_id": "f-2",
                "intent_id": "i-held",
                "title": "Held cache header reflection",
                "status": "held",
                "held_reason": "X-Cache: HIT observed; needs clean replay",
            },
        ],
        measured_coverage=[
            {
                "intent_id": "i-1",
                "method": "GET",
                "host": "api.example.test",
                "path": "/v1/me",
                "http_status": 200,
            }
        ],
        self_reported_coverage=[
            {
                "host": "api.example.test",
                "method": "POST",
                "path": "/api/v1/orders/checkout",
                "test_class": "business_logic",
                "status": "tested",
                "note": "Checked checkout order transition",
            }
        ],
        intents=[
            {
                "intent_id": "i-1",
                "status": "blocked",
                "outcome": "held",
                "result": {"summary": "Needs Vary header re-check"},
                "blockers": ["Rate-limited before Vary verification"],
                "leads": [
                    {
                        "title": "CORS origin reflection",
                        "summary": "Reflected Origin on https://api.example.test/v1/me",
                        "evidence_ref": f"sha256:{sha}",
                    }
                ],
            }
        ],
    )
    signals = normalize_run_signals(run)
    sources = {s["source"] for s in signals}
    assert {
        "lead",
        "finding_confirmed",
        "finding_held",
        "measured_coverage",
        "self_reported_coverage",
        "intent_summary",
        "intent_blocker",
    }.issubset(sources)
    # Duplicate lead appearing in both top-level leads and intent.leads is deduplicated.
    assert sum(1 for s in signals if s["source"] == "lead") == 1
    for sig in signals:
        assert set(sig.keys()) == _SIGNAL_KEYS
        assert sig["signal_id"].startswith("sig-")
        assert isinstance(sig["tags"], list)
    lead_sig = next(s for s in signals if s["source"] == "lead")
    assert lead_sig["evidence_ref"] == f"sha256:{sha}"
    assert lead_sig["host"] == "api.example.test"
    assert lead_sig["path"] == "/v1/me"


def test_unexplored_leads_filter_confirmed_and_generate_followup_intents() -> None:
    run = _base_run(
        leads=[
            {
                "intent_id": "i-blocked",
                "intent_status": "blocked",
                "intent_outcome": "held",
                "title": "Unverified webhook signature fallback",
                "summary": "Endpoint on https://api.example.test/webhooks accepted missing signature",
                "severity_hint": "high",
                "next_step": "Verify HMAC signature validation with clean negative control",
            },
            {
                "intent_id": "i-confirmed",
                "intent_status": "blocked",
                "intent_outcome": "held",
                "title": "Already confirmed lead",
                "summary": "This intent already has a confirmed finding",
                "severity_hint": "high",
            },
            {
                "intent_id": "i-rejected",
                "intent_status": "done",
                "intent_outcome": "rejected",
                "title": "Closed benign observation",
                "summary": "Confirmed not an issue",
            },
        ],
        findings=[
            {
                "finding_id": "find-1",
                "intent_id": "i-confirmed",
                "title": "Confirmed issue",
                "status": "confirmed",
            }
        ],
    )
    report = correlate_run_signals(run)
    assert len(report["unexplored_leads"]) == 1
    lead = report["unexplored_leads"][0]
    assert lead["intent_id"] == "i-blocked"
    assert lead["priority"] == "high"
    assert lead["title"] == "Unverified webhook signature fallback"

    followups = [
        item for item in report["recommended_intents"]
        if item["rule_id"] == "unexplored_lead"
    ]
    assert len(followups) == 1
    assert set(followups[0].keys()) == _RECOMMENDED_INTENT_KEYS
    assert followups[0]["objective"] == (
        "Verify HMAC signature validation with clean negative control"
    )
    assert followups[0]["linked_signals"] == [lead["signal_id"]]


def test_redaction_and_determinism() -> None:
    secret_val = "lasr_demo_secret_token_xyz987"
    register_runtime_secrets({"demo_api_token": secret_val})
    try:
        leads = [
            {
                "intent_id": "i-1",
                "intent_status": "blocked",
                "intent_outcome": "held",
                "title": "Permissive CORS reflection",
                "summary": f"Origin reflected on https://api.example.test/v1/me token={secret_val}",
            },
            {
                "intent_id": "i-2",
                "intent_status": "blocked",
                "intent_outcome": "held",
                "title": "Shared proxy cache hit",
                "summary": "https://api.example.test/v1/me returned X-Cache: HIT and Age: 30",
            },
        ]
        r1 = correlate_run_signals(_base_run(leads=leads))
        r2 = correlate_run_signals(_base_run(leads=list(reversed(leads))))
        assert r1 == r2
        serialized = json.dumps(r1)
        assert secret_val not in serialized
        assert "[REDACTED]" in serialized
    finally:
        unregister_runtime_secrets({"demo_api_token": secret_val})


# ---------------------------------------------------------------------------
# EventStore + HarnessAdapter round-trip and CLI
# ---------------------------------------------------------------------------


def _seed_store_run(db_path: Path, run_id: str = "run-store-1") -> None:
    store = EventStore(db_path)
    try:
        adapter = HarnessAdapter(store)
        adapter.create_run(
            run_id=run_id,
            target="https://app.example.test",
            scope=["app.example.test", "api.example.test"],
        )
        adapter.add_intent(_packet(run_id, "intent-cors"))
        adapter.add_intent(_packet(run_id, "intent-cache"))
        adapter.add_intent(_packet(run_id, "intent-orphan"))

        c1 = adapter.claim(
            run_id=run_id,
            intent_id="intent-cors",
            worker_id="w-1",
            idempotency_key="claim-cors-0001",
        )
        adapter.submit_result(
            _result(
                run_id,
                "intent-cors",
                status="held",
                summary="Observed permissive CORS reflection on api.example.test",
                blockers=["Need Vary: Origin verification"],
                leads=[
                    {
                        "title": "CORS reflects arbitrary Origin",
                        "summary": (
                            "https://api.example.test/v1/account reflects Origin "
                            "with Access-Control-Allow-Credentials: true"
                        ),
                        "category": "cors",
                        "severity_hint": "high",
                        "next_step": "Check Vary: Origin and cache isolation",
                    }
                ],
                coverage_delta=[
                    {
                        "host": "api.example.test",
                        "method": "GET",
                        "path": "/v1/account",
                        "test_class": "misconfig",
                        "status": "blocked",
                        "note": "CORS origin reflected",
                    }
                ],
            ),
            worker_id="w-1",
            claim_token=c1["claim_token"],
        )

        c2 = adapter.claim(
            run_id=run_id,
            intent_id="intent-cache",
            worker_id="w-2",
            idempotency_key="claim-cache-0001",
        )
        adapter.submit_result(
            _result(
                run_id,
                "intent-cache",
                status="held",
                summary="Shared cache headers observed on api.example.test",
                blockers=["Need cache key isolation test"],
                leads=[
                    {
                        "title": "Edge cache HIT on account endpoint",
                        "summary": (
                            "https://api.example.test/v1/account returns "
                            "X-Cache: HIT and Cache-Control: public, s-maxage=120"
                        ),
                        "category": "cache",
                        "severity_hint": "medium",
                    }
                ],
            ),
            worker_id="w-2",
            claim_token=c2["claim_token"],
        )

        c3 = adapter.claim(
            run_id=run_id,
            intent_id="intent-orphan",
            worker_id="w-3",
            idempotency_key="claim-orphan-0001",
        )
        adapter.submit_result(
            _result(
                run_id,
                "intent-orphan",
                status="blocked",
                summary="Pending sandbox credentials for export audit",
                blockers=["Awaiting secondary test account"],
                leads=[
                    {
                        "title": "Unverified CSV export access check",
                        "summary": "https://app.example.test/exports/report.csv requires dual-actor check",
                        "severity_hint": "high",
                    }
                ],
            ),
            worker_id="w-3",
            claim_token=c3["claim_token"],
        )
    finally:
        store.close()


def test_correlate_store_run_round_trip(tmp_path: Path) -> None:
    db_path = tmp_path / "lasr.db"
    _seed_store_run(db_path, run_id="run-store-1")

    store = EventStore(db_path)
    try:
        report = correlate_store_run(store, "run-store-1")
        with pytest.raises(LeadCorrelationError):
            correlate_store_run(store, "run-does-not-exist")
    finally:
        store.close()

    assert set(report.keys()) == _TOP_LEVEL_KEYS
    assert report["run_id"] == "run-store-1"
    assert report["target"] == "https://app.example.test"
    assert report["correlation_count"] >= 1
    triggered = [c["rule_id"] for c in report["correlations"]]
    assert "cors_plus_shared_cache" in triggered
    assert len(report["unexplored_leads"]) == 3
    rec_rules = {r["rule_id"] for r in report["recommended_intents"]}
    assert "cors_plus_shared_cache" in rec_rules
    assert "unexplored_lead" in rec_rules


def test_cli_correlate_leads_json_and_text(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "lasr-cli.db"
    _seed_store_run(db_path, run_id="run-cli-1")

    parser = argparse.ArgumentParser(prog="lasr")
    sub = parser.add_subparsers(dest="cmd", required=True)
    add_lead_correlator_parser(sub)

    args_json = parser.parse_args(
        ["correlate-leads", "--db", str(db_path), "--run-id", "run-cli-1", "--json"]
    )
    cmd_correlate_leads(args_json)
    out_json = capsys.readouterr().out
    parsed = json.loads(out_json)
    assert parsed["run_id"] == "run-cli-1"
    assert "cors_plus_shared_cache" in parsed["summary"]["rules_triggered"]

    args_text = parser.parse_args(
        ["correlate-leads", "--db", str(db_path), "--run-id", "run-cli-1"]
    )
    cmd_correlate_leads(args_text)
    out_text = capsys.readouterr().out
    assert "correlate-leads run-cli-1" in out_text
    assert "cors_plus_shared_cache" in out_text
    assert "unexplored" in out_text
