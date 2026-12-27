"""Tests for LASR target ROI scoring, scope importers, worker templates, and CampaignManager."""
from __future__ import annotations

import argparse
import http.server
import json
import os
import socketserver
import threading
from typing import Any

import pytest

from lasr.campaign import (
    WORKER_TEMPLATES,
    CampaignConflict,
    CampaignError,
    CampaignManager,
    add_campaign_parser,
    cmd_campaign,
    import_burp_scope,
    import_hackerone_scope,
    rank_targets_by_roi,
    score_target_roi,
)
from lasr.coverage import TEST_CLASSES
from lasr.harness import EVIDENCE_KINDS
from lasr.store import EventStore, IdempotencyConflict


# ---------------------------------------------------------------------------
# 1. Target ROI Scorer & Ranker
# ---------------------------------------------------------------------------

def test_score_target_roi_positive_signals_and_tiers():
    high = score_target_roi(
        "checkout-staging.example.test:8443",
        {
            "has_auth": True,
            "has_graphql": True,
            "has_payment": True,
            "has_admin": True,
            "mutating_endpoints": 12,
            "nextjs": True,
            "js_chunks": 18,
            "mobile_api": True,
        },
    )
    assert high["host"] == "checkout-staging.example.test:8443"
    assert high["score"] == 100
    assert high["tier"] == "P0"
    assert high["waf_friction"] is False
    assert "identity_sso" in high["recommended_templates"]
    assert "authz_idor" in high["recommended_templates"]
    assert "business_logic" in high["recommended_templates"]
    assert "mobile_apk" in high["recommended_templates"]
    assert "recon_surface" in high["recommended_templates"]

    mid = score_target_roi(
        "api.example.test",
        {
            "has_auth": True,
            "endpoints": [
                "POST /v1/orders",
                "PATCH /v1/orders/1",
                "DELETE /v1/orders/1",
                "PUT /v1/orders/1",
                "GET /v1/orders",
            ],
        },
    )
    assert 50 <= mid["score"] < 75
    assert mid["tier"] == "P1"

    plain = score_target_roi("app.example.test", {"has_auth": True})
    assert plain["score"] == 25
    assert plain["tier"] == "P2"

    portal = score_target_roi("portal.example.test", {"has_auth": True})
    assert portal["score"] == 39
    assert portal["tier"] == "P2"

    minimal = score_target_roi("misc.example.test")
    assert minimal["score"] < 25
    assert minimal["tier"] == "P3"
    assert minimal["recommended_templates"] == ["recon_surface"]


def test_score_target_roi_waf_friction_and_static_demotion():
    waf_pay = score_target_roi(
        "pay.example.test",
        {
            "has_auth": True,
            "has_rest_api": True,
            "mutating_endpoints": 8,
            "waf_blocked": True,
            "waf_block_rate": 0.85,
        },
    )
    assert waf_pay["waf_friction"] is True
    assert any("waf_friction" in reason for reason in waf_pay["reasons"])
    assert waf_pay["score"] > 0

    static_cdn = score_target_roi("cdn.example.test")
    assert static_cdn["score"] == 0
    assert static_cdn["tier"] == "P3"
    assert any("static-only" in reason for reason in static_cdn["reasons"])

    explicit_static = score_target_roi(
        "promo.example.test",
        {"static_only": True, "marketing": True},
    )
    assert explicit_static["score"] == 0
    assert explicit_static["tier"] == "P3"

    # Standard www host without static_only flag must not receive CDN demotion.
    www_app = score_target_roi("www.example.test", {"spa": True})
    assert www_app["score"] > 10
    assert not any("static-only" in r for r in www_app["reasons"])


def test_score_target_roi_custom_port_and_mobile_prefix():
    standard_port = score_target_roi("app.example.test", {"port": 443})
    custom_port = score_target_roi("app.example.test", {"port": 8443})
    assert custom_port["score"] > standard_port["score"]
    assert any("custom non-standard port" in r for r in custom_port["reasons"])

    mobile_api = score_target_roi(
        "gateway.example.test",
        {"endpoints": ["GET /api/mobile/profile", "POST /v1/session"]},
    )
    assert "mobile_apk" in mobile_api["recommended_templates"]
    assert any("mobile API" in r for r in mobile_api["reasons"])


def test_rank_targets_by_roi_deterministic_and_keeps_waf_targets():
    targets = [
        {"host": "cdn.example.test"},
        {
            "host": "pay.example.test",
            "signals": {"has_auth": True, "has_payment": True, "waf_blocked": True},
        },
        {
            "host": "checkout-dev.example.test:8443",
            "signals": {"has_auth": True, "has_api": True, "mutating_endpoints": 10},
        },
        {"host": "api.example.test", "has_rest_api": True, "has_auth": True},
    ]
    ranked_a = rank_targets_by_roi(targets)
    ranked_b = rank_targets_by_roi(list(reversed(targets)))
    assert ranked_a == ranked_b
    hosts = [item["host"] for item in ranked_a]
    assert hosts[0] == "checkout-dev.example.test:8443"
    assert "pay.example.test" in hosts
    assert hosts[-1] == "cdn.example.test"


# ---------------------------------------------------------------------------
# 2. Offline Scope Importers (Burp Suite & HackerOne)
# ---------------------------------------------------------------------------

def test_import_burp_scope_and_no_wildcard_widening():
    burp_config = {
        "target": {
            "scope": {
                "advanced_mode": True,
                "include": [
                    {
                        "enabled": True,
                        "host": r"^api\.example\.test$",
                        "protocol": "https",
                        "port": "^443$",
                        "file": "^/v1/.*",
                    },
                    {
                        "enabled": True,
                        "host": r"^admin\.example\.test$",
                        "protocol": "https",
                        "port": "^8443$",
                    },
                    {
                        "enabled": True,
                        "host": r"^(.*\.)?sub\.example\.test$",
                        "protocol": "any",
                    },
                    {
                        "enabled": True,
                        "host": r"^(dev|staging)\.example\.test$",
                    },
                    {
                        "enabled": False,
                        "host": r"^disabled\.example\.test$",
                    },
                    # Partial-label regex and broad wildcards MUST NOT widen:
                    {
                        "enabled": True,
                        "host": r"^app-.*\.example\.test$",
                    },
                    {
                        "enabled": True,
                        "host": r"^.*$",
                    },
                    {
                        "enabled": True,
                        "host": r"^.*\.test$",
                    },
                    {
                        "enabled": True,
                        "host": r"^exact\.example\.test$",
                        "file": r"^/users/[0-9]+/secret$",
                    },
                ],
                "exclude": [
                    {
                        "enabled": True,
                        "host": r"^api\.example\.test$",
                        "protocol": "https",
                        "file": "^/v1/logout.*",
                    },
                    {
                        "enabled": True,
                        "host": r"^dev\.example\.test$",
                    },
                ],
            }
        }
    }
    imported = import_burp_scope(burp_config)
    in_scope = imported["in_scope"]
    out_scope = imported["out_of_scope"]

    assert "https://api.example.test/v1" in in_scope
    assert "https://admin.example.test:8443" in in_scope
    assert "sub.example.test" in in_scope
    assert "*.sub.example.test" in in_scope
    assert "staging.example.test" in in_scope
    # Excluded whole host was pruned from in_scope, path exclude kept separate.
    assert "dev.example.test" not in in_scope
    assert "dev.example.test" in out_scope
    assert "https://api.example.test/v1/logout" in out_scope
    # Disabled and widened entries never appear.
    assert "disabled.example.test" not in in_scope
    assert "*.example.test" not in in_scope
    assert "*" not in in_scope
    assert "*.test" not in in_scope
    assert "exact.example.test" not in in_scope
    assert "exact.example.test/users" not in in_scope


def test_import_burp_scope_simple_prefix_and_validation():
    simple = {
        "include": [{"enabled": True, "prefix": "https://portal.example.test/app"}],
        "exclude": [{"enabled": True, "prefix": "https://portal.example.test/app/logout"}],
    }
    res = import_burp_scope(simple)
    assert res["in_scope"] == ["https://portal.example.test/app"]
    assert res["out_of_scope"] == ["https://portal.example.test/app/logout"]

    with pytest.raises(CampaignError):
        import_burp_scope({"not_scope": {}})


def test_import_hackerone_scope_formats_and_no_widening():
    h1_program = {
        "data": {
            "id": "1",
            "type": "program",
            "relationships": {
                "structured_scopes": {
                    "data": [
                        {
                            "id": "10",
                            "type": "structured-scope",
                            "attributes": {
                                "asset_identifier": "https://api.example.test/v1/*",
                                "asset_type": "URL",
                                "eligible_for_bounty": True,
                                "eligible_for_submission": True,
                            },
                        },
                        {
                            "id": "11",
                            "type": "structured-scope",
                            "attributes": {
                                "asset_identifier": "*.portal.example.test",
                                "asset_type": "WILDCARD",
                                "eligible_for_bounty": True,
                                "eligible_for_submission": True,
                            },
                        },
                        {
                            "id": "12",
                            "type": "structured-scope",
                            "attributes": {
                                # Non-wildcard identifier under WILDCARD must not widen!
                                "asset_identifier": "vdp.example.test",
                                "asset_type": "WILDCARD",
                                "eligible_for_bounty": False,
                                "eligible_for_submission": True,
                            },
                        },
                        {
                            "id": "13",
                            "type": "structured-scope",
                            "attributes": {
                                "asset_identifier": "legacy.example.test",
                                "asset_type": "URL",
                                "eligible_for_bounty": False,
                                "eligible_for_submission": False,
                            },
                        },
                        {
                            "id": "14",
                            "type": "structured-scope",
                            "attributes": {
                                # Partial label wildcard must NOT widen to *.example.test
                                "asset_identifier": "dev-*.example.test",
                                "asset_type": "WILDCARD",
                                "eligible_for_bounty": True,
                                "eligible_for_submission": True,
                            },
                        },
                        {
                            "id": "15",
                            "type": "structured-scope",
                            "attributes": {
                                # TLD wildcard must NOT pass
                                "asset_identifier": "*.com",
                                "asset_type": "WILDCARD",
                                "eligible_for_bounty": True,
                                "eligible_for_submission": True,
                            },
                        },
                        {
                            "id": "16",
                            "type": "structured-scope",
                            "attributes": {
                                # Mobile store bundle ID must not be treated as a domain host
                                "asset_identifier": "com.example.mobile",
                                "asset_type": "GOOGLE_PLAY_APP_ID",
                                "eligible_for_bounty": True,
                                "eligible_for_submission": True,
                            },
                        },
                        {
                            "id": "17",
                            "type": "structured-scope",
                            "attributes": {
                                "asset_identifier": "https://github.com/org/backend-api",
                                "asset_type": "SOURCE_CODE",
                                "eligible_for_bounty": True,
                                "eligible_for_submission": True,
                            },
                        },
                    ]
                }
            },
        }
    }
    imported = import_hackerone_scope(h1_program)
    assert "https://api.example.test/v1" in imported["in_scope"]
    assert "*.portal.example.test" in imported["in_scope"]
    assert "vdp.example.test" in imported["in_scope"]
    assert "*.vdp.example.test" not in imported["in_scope"]
    assert "*.example.test" not in imported["in_scope"]
    assert "*.com" not in imported["in_scope"]
    assert "com.example.mobile" not in imported["in_scope"]
    assert "repo:org/backend-api" in imported["in_scope"]
    assert imported["out_of_scope"] == ["legacy.example.test"]

    list_res = import_hackerone_scope([
        {
            "asset_identifier": "app.example.test",
            "asset_type": "URL",
            "eligible_for_submission": True,
        },
        {
            "asset_identifier": "app.example.test",
            "asset_type": "URL",
            "eligible_for_submission": False,
        },
    ])
    assert list_res == {"in_scope": [], "out_of_scope": ["app.example.test"]}

    with pytest.raises(CampaignError):
        import_hackerone_scope({"unexpected": 123})


# ---------------------------------------------------------------------------
# 3. Worker Templates
# ---------------------------------------------------------------------------

def test_worker_templates_complete_and_harness_valid():
    expected = {
        "recon_surface",
        "authz_idor",
        "business_logic",
        "identity_sso",
        "mobile_apk",
        "whitebox_re",
    }
    assert set(WORKER_TEMPLATES) == expected
    for name, tpl in WORKER_TEMPLATES.items():
        assert isinstance(tpl["objective_template"], str) and tpl["objective_template"]
        assert isinstance(tpl["default_constraints"], list) and tpl["default_constraints"]
        budget = tpl["default_budget"]
        assert isinstance(budget["tool_calls"], int) and budget["tool_calls"] >= 1
        assert budget["minutes"] > 0
        assert set(tpl["evidence_required"]).issubset(EVIDENCE_KINDS)
        assert 30 <= tpl["lease_seconds"] <= 86400
        assert set(tpl["test_classes"]).issubset(TEST_CLASSES)


# ---------------------------------------------------------------------------
# 4. CampaignManager Orchestrator, Idempotency, Leads, Starvation, Observations
# ---------------------------------------------------------------------------

def test_campaign_create_grouping_idempotency_and_conflicts(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        mgr = CampaignManager(store)
        hosts = [f"svc{i}.example.test" for i in range(8)] + ["pay.example.test"]
        created = mgr.create_campaign(
            "camp-01",
            hosts,
            templates=["recon_surface", "authz_idor"],
            budget_per_intent={"tool_calls": 12, "minutes": 8},
            group_size=4,
        )
        assert created["idempotent_replay"] is False
        assert len(created["runs"]) >= 2
        for run in created["runs"]:
            assert 3 <= len(run["hosts"]) <= 5
            run_status = mgr.adapter.status(run["run_id"])
            assert len(run_status["intents"]) == len(run["hosts"]) * 2
            for intent in run_status["intents"]:
                assert intent["budget"]["tool_calls"] == 12
                assert intent["budget"]["minutes"] == 8.0

        # Idempotent replay (even with shuffled host order) succeeds without duplication.
        replay = mgr.create_campaign(
            "camp-01",
            list(reversed(hosts)),
            templates=["recon_surface", "authz_idor"],
            budget_per_intent={"tool_calls": 12, "minutes": 8},
            group_size=4,
        )
        assert replay["idempotent_replay"] is True

        # Conflicting config rejects cleanly and creates zero extra runs.
        before_events = len(store.list_events(limit=100_000))
        with pytest.raises((CampaignConflict, IdempotencyConflict)):
            mgr.create_campaign(
                "camp-01",
                ["different.example.test"],
                templates=["recon_surface"],
            )
        assert len(store.list_events(limit=100_000)) == before_events

        campaigns = mgr.list_campaigns()
        assert len(campaigns) == 1
        assert campaigns[0]["campaign_id"] == "camp-01"
        assert campaigns[0]["total_intents"] == 18
    finally:
        store.close()


def test_campaign_one_run_per_host_and_scheme_pinned_scope(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        mgr = CampaignManager(store)
        created = mgr.create_campaign(
            "camp-pinned",
            [
                {"host": "api.example.test", "signals": {"has_auth": True, "has_api": True}},
                {"host": "pay.example.test", "signals": {"has_payment": True}},
            ],
            scope_by_host={
                "api.example.test": ["https://api.example.test/v1"],
                "pay.example.test": ["https://pay.example.test/checkout"],
            },
            one_run_per_host=True,
        )
        assert len(created["runs"]) == 2
        assert all(len(r["hosts"]) == 1 for r in created["runs"])
        for run in created["runs"]:
            st = mgr.adapter.status(run["run_id"])
            assert st["counts"]["pending"] == len(run["intents"])
    finally:
        store.close()


class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/v1/orders/1":
            body = b'{"order_id":1,"owner":"alice","secret_note":"cross-tenant leak"}'
            self.send_response(200)
        else:
            body = b'{"error":"forbidden"}'
            self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def test_campaign_status_lead_promotion_findings_and_starved_hosts(tmp_path):
    class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    server = _Server(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    store = EventStore(tmp_path / "lasr.db")
    try:
        mgr = CampaignManager(store)
        created = mgr.create_campaign(
            "camp-e2e",
            [
                {
                    "host": f"127.0.0.1:{port}",
                    "scope": [f"http://127.0.0.1:{port}"],
                    "signals": {"has_auth": True, "has_api": True},
                },
                {
                    "host": "mobile.example.test",
                    "signals": {"mobile_api": True},
                },
                {
                    "host": "quiet.example.test",
                    "signals": {"has_admin": True},
                },
            ],
            templates=["recon_surface", "mobile_apk", "authz_idor"],
            one_run_per_host=True,
        )

        run_by_host = {r["hosts"][0]: r for r in created["runs"]}
        api_host = f"127.0.0.1:{port}"
        api_run = run_by_host[api_host]
        mobile_run = run_by_host["mobile.example.test"]

        api_authz_intent = next(
            it["intent_id"] for it in api_run["intents"] if it["template"] == "authz_idor"
        )
        mobile_intent = next(
            it["intent_id"] for it in mobile_run["intents"] if it["template"] == "mobile_apk"
        )

        # 1) Mobile worker submits a lead pointing at the API host -> promotes to api authz_idor.
        m_claim = mgr.adapter.claim(
            run_id=mobile_run["run_id"],
            intent_id=mobile_intent,
            worker_id="w-mobile",
            idempotency_key="claim-mobile-1",
        )
        mgr.adapter.submit_result(
            {
                "schema_version": "0.1.0",
                "run_id": mobile_run["run_id"],
                "intent_id": mobile_intent,
                "idempotency_key": "res-mobile-1",
                "status": "rejected",
                "summary": f"Mobile app calls http://{api_host}/v1/orders/1 without tenant header",
                "evidence_refs": [],
                "negative_control_ref": None,
                "coverage_delta": [],
                "blockers": [],
                "next_intent": f"Test IDOR on {api_host}/v1/orders/1 with bob session",
                "usage": {"tool_calls": 2, "minutes": 1.0, "tokens": 100},
            },
            worker_id="w-mobile",
            claim_token=m_claim["claim_token"],
        )

        # 2) API worker performs real loopback observe_http + negative control -> confirmed finding.
        a_claim = mgr.adapter.claim(
            run_id=api_run["run_id"],
            intent_id=api_authz_intent,
            worker_id="w-api",
            idempotency_key="claim-api-1",
        )
        pos_obs = mgr.adapter.observe_http(
            run_id=api_run["run_id"],
            intent_id=api_authz_intent,
            worker_id="w-api",
            claim_token=a_claim["claim_token"],
            url=f"http://{api_host}/v1/orders/1",
            identity_label="bob",
            headers={"Authorization": "Bearer bob-token"},
        )
        neg_obs = mgr.adapter.observe_http(
            run_id=api_run["run_id"],
            intent_id=api_authz_intent,
            worker_id="w-api",
            claim_token=a_claim["claim_token"],
            url=f"http://{api_host}/v1/orders/999",
            kind="negative_control",
            identity_label="anon",
        )
        mgr.adapter.submit_result(
            {
                "schema_version": "0.1.0",
                "run_id": api_run["run_id"],
                "intent_id": api_authz_intent,
                "idempotency_key": "res-api-1",
                "status": "confirmed",
                "summary": "Cross-tenant order read confirmed on loopback fixture",
                "evidence_refs": [pos_obs["evidence_ref"]],
                "negative_control_ref": neg_obs["evidence_ref"],
                "coverage_delta": [
                    {
                        "host": api_host,
                        "method": "GET",
                        "path": "/v1/orders/1",
                        "test_class": "access_control",
                        "status": "finding",
                    }
                ],
                "blockers": [],
                "next_intent": None,
                "usage": {"tool_calls": 2, "minutes": 1.0, "tokens": 200},
            },
            worker_id="w-api",
            claim_token=a_claim["claim_token"],
        )
        mgr.adapter.record_finding(
            run_id=api_run["run_id"],
            intent_id=api_authz_intent,
            idempotency_key="find-api-1",
            finding={
                "finding_id": "f-api-1",
                "title": "Cross-tenant order exposure",
                "severity": "high",
                "description": "Bob accessed Alice order 1",
                "verification_method": "cross-identity HTTP diff",
                "evidence_ref": pos_obs["evidence_ref"],
                "evidence_quote": "cross-tenant leak",
                "negative_control_ref": neg_obs["evidence_ref"],
                "proof_level": 3,
                "caller_privilege": "user",
                "upstream_verified": True,
                "stubbed_components": [],
            },
        )

        # 3) Status aggregates runs, findings, promoted leads, starved hosts, and completion %.
        status = mgr.campaign_status("camp-e2e")
        assert status["total_runs"] == 3
        assert status["total_intents"] == 9
        assert status["counts"]["done"] == 2
        assert status["counts"]["pending"] == 7
        assert status["completion_pct"] == round(2 / 9 * 100.0, 2)
        assert status["confirmed_finding_count"] == 1
        assert status["confirmed_findings"][0]["finding_id"] == "f-api-1"

        assert "quiet.example.test" in status["starved_hosts"]
        assert "mobile.example.test" in status["starved_hosts"]
        assert api_host not in status["starved_hosts"]
        assert api_host not in status["zero_observation_hosts"]

        assert any(
            lead["target_host"] == api_host
            and lead["target_template"] == "authz_idor"
            and lead["target_intent_id"] == api_authz_intent
            for lead in status["promoted_leads"]
        )

        # Verify campaign.lead_promoted persisted in the same EventStore and is idempotent.
        seq_after_first = store.max_seq()
        lead_events = store.events_by_type("campaign.lead_promoted")
        assert lead_events
        status_again = mgr.campaign_status("camp-e2e")
        assert store.max_seq() == seq_after_first
        assert status_again["promoted_leads"] == status["promoted_leads"]
    finally:
        store.close()
        server.shutdown()
        server.server_close()


def test_campaign_lead_boundary_and_secret_redaction(tmp_path, monkeypatch):
    secret = "super-secret-campaign-token-9988"
    monkeypatch.setenv("CAMPAIGN_API_KEY", secret)
    store = EventStore(tmp_path / "lasr.db")
    try:
        mgr = CampaignManager(store)
        created = mgr.create_campaign(
            "camp-sec",
            [
                {"host": "example.test", "signals": {"has_auth": True}},
                {"host": "api.example.test", "signals": {"has_api": True}},
            ],
            templates=["recon_surface", "authz_idor"],
            one_run_per_host=True,
        )
        run0 = created["runs"][0]
        intent0 = run0["intents"][0]["intent_id"]
        c = mgr.adapter.claim(
            run_id=run0["run_id"],
            intent_id=intent0,
            worker_id="w1",
            idempotency_key="claim-sec-1",
        )
        # Mentioning evil-example.test must NOT falsely match example.test!
        mgr.adapter.submit_result(
            {
                "schema_version": "0.1.0",
                "run_id": run0["run_id"],
                "intent_id": intent0,
                "idempotency_key": "res-sec-1",
                "status": "held",
                "summary": f"Observed {secret}",
                "evidence_refs": [],
                "negative_control_ref": None,
                "coverage_delta": [],
                "blockers": [f"Blocked by token {secret}; external redirect to evil-example.test"],
                "next_intent": None,
                "usage": {"tool_calls": 1, "minutes": 1.0, "tokens": 50},
            },
            worker_id="w1",
            claim_token=c["claim_token"],
        )
        st = mgr.campaign_status("camp-sec")
        raw_dump = json.dumps(st)
        assert secret not in raw_dump
        assert "[REDACTED]" in raw_dump
        # Blocker stayed attributed to source host rather than matching evil-example.test.
        for lead in st["promoted_leads"]:
            assert lead["target_host"] in {"example.test", "api.example.test"}
            assert "evil-example.test" not in lead["target_host"]
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 5. CLI Helpers (add_campaign_parser & cmd_campaign)
# ---------------------------------------------------------------------------

def _run_cli(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(prog="lasr")
    sub = parser.add_subparsers(dest="command", required=True)
    add_campaign_parser(sub)
    args = parser.parse_args(["campaign", *argv])
    cmd_campaign(args)


def test_campaign_cli_end_to_end(tmp_path, capsys):
    burp_file = tmp_path / "burp.json"
    burp_file.write_text(
        json.dumps({
            "target": {
                "scope": {
                    "include": [
                        {"enabled": True, "host": r"^api\.example\.test$"},
                        {"enabled": True, "host": r"^pay\.example\.test$"},
                    ],
                    "exclude": [
                        {"enabled": True, "host": r"^legacy\.example\.test$"},
                    ],
                }
            }
        }),
        encoding="utf-8",
    )

    scope_out = tmp_path / "imported-scope.json"
    _run_cli(["import-scope", "--file", str(burp_file), "--out", str(scope_out), "--json"])
    imp_out = json.loads(capsys.readouterr().out)
    assert imp_out["in_scope"] == ["api.example.test", "pay.example.test"]
    assert imp_out["out_of_scope"] == ["legacy.example.test"]
    assert (os.stat(scope_out).st_mode & 0o777) == 0o600

    _run_cli(["roi", "--target", "pay.example.test", "--target", "cdn.example.test", "--json"])
    roi_out = json.loads(capsys.readouterr().out)
    assert roi_out["targets"][0]["host"] == "pay.example.test"

    db_path = tmp_path / "camp.db"
    # Reject out-of-scope target when --scope-file is supplied.
    with pytest.raises(SystemExit) as exc_info:
        _run_cli([
            "create", "--db", str(db_path), "--campaign-id", "cli-bad",
            "--scope-file", str(burp_file), "--target", "legacy.example.test",
        ])
    assert exc_info.value.code == 5
    capsys.readouterr()

    _run_cli([
        "create", "--db", str(db_path), "--campaign-id", "cli-1",
        "--scope-file", str(burp_file), "--template", "recon_surface", "--json",
    ])
    created_out = json.loads(capsys.readouterr().out)
    assert created_out["campaign_id"] == "cli-1"

    _run_cli(["status", "--db", str(db_path), "--campaign-id", "cli-1", "--json"])
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["counts"]["pending"] == 2

    _run_cli(["list", "--db", str(db_path), "--json"])
    list_out = json.loads(capsys.readouterr().out)
    assert len(list_out["campaigns"]) == 1

    # Text output paths also work cleanly.
    _run_cli(["list", "--db", str(db_path)])
    assert "cli-1" in capsys.readouterr().out
    _run_cli(["status", "--db", str(db_path), "--campaign-id", "cli-1"])
    assert "Campaign cli-1" in capsys.readouterr().out
    _run_cli(["roi", "--target", "api.example.test"])
    assert "ROI Ranking" in capsys.readouterr().out
    _run_cli(["import-scope", "--file", str(burp_file)])
    assert "in_scope" in capsys.readouterr().out

    # Conflict (exit 3) when re-creating same campaign_id with different template via CLI.
    with pytest.raises(SystemExit) as conflict_exc:
        _run_cli([
            "create", "--db", str(db_path), "--campaign-id", "cli-1",
            "--scope-file", str(burp_file), "--template", "authz_idor",
        ])
    assert conflict_exc.value.code == 3
    capsys.readouterr()

    # Empty DB list output.
    empty_db = tmp_path / "empty.db"
    _run_cli(["list", "--db", str(empty_db)])
    assert "No campaigns found" in capsys.readouterr().out


def test_campaign_validation_wildcards_and_manual_lead_promotion(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    try:
        mgr = CampaignManager(store)
        with pytest.raises(CampaignError):
            mgr.create_campaign("bad id", ["api.example.test"])
        with pytest.raises(CampaignError):
            mgr.create_campaign("c-empty", [])
        with pytest.raises(CampaignError):
            mgr.create_campaign("c-bad-tpl", ["api.example.test"], templates=["nonexistent"])
        with pytest.raises(CampaignError):
            mgr.create_campaign(
                "c-bad-budget",
                ["api.example.test"],
                budget_per_intent={"tool_calls": 0},
            )

        # Wildcard targets are preserved rather than silently dropped by build_launch_groups.
        created = mgr.create_campaign(
            "camp-wild",
            ["api.example.test", "*.sub.example.test"],
            templates=["recon_surface", "authz_idor"],
        )
        all_hosts = [h for r in created["runs"] for h in r["hosts"]]
        assert "api.example.test" in all_hosts
        assert "*.sub.example.test" in all_hosts

        # Manual promote_lead records campaign.lead_promoted and surfaces in campaign_status.
        src_run = created["runs"][0]["run_id"]
        src_intent = created["runs"][0]["intents"][0]["intent_id"]
        promoted = mgr.promote_lead(
            "camp-wild",
            source_run_id=src_run,
            source_intent_id=src_intent,
            target_host="api.example.test",
            target_template="authz_idor",
            signal="GraphQL mutation lacks tenant check",
        )
        assert promoted["target_host"] == "api.example.test"
        assert promoted["target_template"] == "authz_idor"
        st = mgr.campaign_status("camp-wild", persist_leads=False)
        assert any(item["lead_id"] == promoted["lead_id"] for item in st["promoted_leads"])
    finally:
        store.close()
