"""Tests for the local WAF and pentest benchmark."""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

import pytest

from lasr import cli
from lasr.waf_benchmark import LocalWafLab, probe_live_waf, run_waf_benchmark


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get(url: str, headers: dict[str, str] | None = None,
         method: str = "GET"):
    request = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        with _opener().open(request, timeout=5) as response:
            lowered = {key.lower(): value
                       for key, value in response.headers.items()}
            return response.status, lowered, response.read().decode()
    except urllib.error.HTTPError as exc:
        lowered = {key.lower(): value
                   for key, value in (exc.headers or {}).items()}
        return exc.code, lowered, exc.read().decode("utf-8", "replace")


def test_waf_lab_enforces_js_challenge_and_clearance_cookie():
    lab = LocalWafLab(seed=1234)
    try:
        status, headers, body = _get(lab.base + "/challenge")
        assert status == 403
        assert headers.get("cf-mitigated") == "challenge"
        assert "Attention Required" in body
        assert "document.cookie" in body
        assert "cf_clearance=" in body

        status, _headers, _body = _get(
            lab.base + "/challenge",
            {"Cookie": "cf_clearance=wrong-value"})
        assert status == 403

        status, _headers, body = _get(
            lab.base + "/challenge",
            {"Cookie": lab.clearance_cookie})
        assert status == 200
        assert "cleared" in body

        status, _headers, _body = _get(
            lab.base + "/always-blocked",
            {"Cookie": lab.clearance_cookie})
        assert status == 403
        status, _headers, _body = _get(lab.base + "/blocked")
        assert status == 403
    finally:
        lab.close()


def test_waf_lab_supports_clearance_cookie_reflection_and_playbook_routes():
    lab = LocalWafLab(seed=1234)
    try:
        status, headers, body = _get(lab.base + "/set-clearance")
        assert status == 200
        assert f"cf_clearance={lab.clearance_token}" in headers.get(
            "set-cookie", "")
        assert "cf_clearance=" in body or "cached" in body

        status, _headers, body = _get(
            lab.base + "/reflect?lasr_probe=bench-marker")
        assert status == 200
        assert "bench-marker" in body

        status, headers, _body = _get(
            lab.base + "/api/headers", method="OPTIONS")
        assert status == 200
        assert "OPTIONS" in headers.get("allow", "")

        status, _headers, body = _get(lab.base + "/")
        assert status == 200
        assert "/docs" in body and "/app.js" in body
        status, _headers, body = _get(lab.base + "/docs")
        assert status == 200
        assert 'action="/api/search"' in body
        status, _headers, body = _get(lab.base + "/swagger.json")
        assert status == 200
        assert "/api/legacy/users" in body
        status, _headers, body = _get(lab.base + "/api/v2/health")
        assert status == 200
        assert "healthy" in body
    finally:
        lab.close()


def test_waf_lab_rate_limit_returns_retry_after_once():
    lab = LocalWafLab(seed=1234)
    try:
        status, headers, _body = _get(lab.base + "/api/items/limited")
        assert status == 429
        assert headers.get("retry-after") == "1"
        status, _headers, body = _get(lab.base + "/api/items/limited")
        assert status == 200
        assert '"limited"' in body
    finally:
        lab.close()


@pytest.fixture(scope="module")
def benchmark_runs():
    first = run_waf_benchmark(seed=1234)
    second = run_waf_benchmark(seed=1234)
    return first, second


def test_benchmark_deterministic_and_all_scenarios_pass(benchmark_runs):
    first, second = benchmark_runs
    assert first == second
    assert first["passed"] is True
    assert first["score"] == 1.0
    names = [scenario["name"] for scenario in first["scenarios"]]
    assert names == [
        "waf_state_recovery",
        "waf_ladder_full",
        "rate_limit_backoff",
        "recon_surface",
        "playbook_suite",
        "proxy_tls_identity",
    ]
    assert all(scenario["passed"] is True for scenario in first["scenarios"])
    details = {scenario["name"]: scenario["details"]
               for scenario in first["scenarios"]}

    waf = details["waf_state_recovery"]
    assert waf["browser_backend"] == "camoufox"
    assert waf["rungs"] == [
        "reduce_rate", "tls_impersonate", "browser_handoff"]
    assert waf["handoff_required"] is True
    assert waf["handoff_cleared"] is True
    assert waf["handoff_replayed"] is True
    assert waf["replay_status"] == 200
    assert waf["replay_state"] == "cleared"
    assert waf["clearance_cached"] is True
    assert waf["clearance_cookie_names"] == ["cf_clearance"]
    assert waf["clearance_sources"] == ["browser_solve"]
    assert waf["clearance_cached_event"] is True
    assert waf["clearance_invalidated_event"] is True
    assert waf["host_state_event"] is True
    assert waf["browser_challenge_solved"] is True
    assert waf["browser_evidence_redacted"] is True
    assert waf["identity_cookie_synced"] is True
    assert waf["second_block_replayed"] is True
    assert waf["second_block_status"] == 403
    assert waf["second_block_stopped"] is True

    ladder = details["waf_ladder_full"]
    assert ladder["rungs"] == [
        "reduce_rate", "tls_impersonate", "browser_handoff", "sync_cookie",
        "replay_request", "cache_clearance", "rotate_proxy", "backoff",
        "operator_review",
    ]
    assert ladder["blocked_statuses"] == [403] * 10
    assert ladder["clearance_set_status"] == 200
    assert ladder["clearance_action"] == "cache_clearance"
    assert ladder["clearance_sources"] == ["http_response"]
    assert ladder["invalidated_event"] is True
    assert ladder["expired_event"] is True
    assert ladder["expired_state_clearance_cached"] is False
    assert ladder["post_expiry_status"] == 403
    assert ladder["post_expiry_cookie_sent"] is False
    assert ladder["real_ttl_wait_observed"] is True

    rate = details["rate_limit_backoff"]
    assert rate["first_status"] == 429
    assert rate["final_status"] == 200
    assert rate["retries"] == 1
    assert rate["retry_after_seconds"] == 1.0
    assert rate["delay_seconds"] == 1.0
    assert rate["sleep_calls"] == [1.0]
    assert rate["pacing_clock"] == "monotonic"
    assert rate["wall_clock_wait_observed"] is True

    recon = details["recon_surface"]
    assert recon["precision"] == 1.0
    assert recon["recall"] == 1.0
    assert recon["false_positives"] == 0
    assert recon["false_negatives"] == 0
    assert recon["expected_count"] == recon["found_count"]
    assert recon["expected_count"] >= 20
    assert set(recon["sources"]) >= {
        "graphql", "html", "js", "openapi", "robots", "sitemap"}
    assert recon["params_verified"] is True
    assert recon["root_status"] == 200
    assert recon["docs_status"] == 200
    assert recon["js_status"] == 200

    playbook = details["playbook_suite"]
    assert playbook["playbooks_run"] == [
        "access-control-compare", "auth-baseline",
        "injection-differential", "misconfig-headers", "ssrf-callback",
        "xss-reflection",
    ]
    assert playbook["completed_events"] == 6
    assert playbook["error_count"] == 0
    assert playbook["xss_stopped_early"] is True
    assert playbook["xss_stop_step"] == "reflected"
    assert playbook["xss_steps_run"] == 1
    assert playbook["identity_diff_different"] is True
    assert playbook["auth_baseline_statuses"] == [401, 200]
    assert playbook["oob_token_issued"] is True
    assert playbook["misconfig_options_status"] == 200
    chain = playbook["attack_chain"]
    assert chain["count"] >= 1
    assert "escalates_to" in chain["relations"]
    assert "shares_endpoint" in chain["relations"]
    assert "finding" in chain["summary"]["kinds"]
    assert "playbook" in chain["summary"]["kinds"]

    proxy = details["proxy_tls_identity"]
    assert proxy["scheme"] == "https"
    assert proxy["tls_handshake_authenticated"] is True
    assert proxy["alice_tls_backend"] == "curl_cffi"
    assert proxy["bob_tls_backend"] == "curl_cffi"
    assert proxy["alice_headers_match_fingerprint"] is True
    assert proxy["bob_headers_match_fingerprint"] is True
    assert proxy["alice_proxy_label"] == "us-1"
    assert proxy["bob_proxy_label"] == "eu-1"
    assert proxy["alice_sticky_repeat_label"] == "us-1"
    assert proxy["rotation_action"] == "rotate_proxy"
    assert proxy["rotation_event"] is True
    assert proxy["rotated_to_other_proxy"] is True
    assert proxy["rotation_to_label"] == "eu-1"
    assert proxy["post_rotation_status"] == 200
    assert proxy["post_rotation_proxy_label"] == "eu-1"
    assert proxy["post_rotation_proxy_switched"] is True


def test_benchmark_json_schema_stable_and_limitations_explicit(benchmark_runs):
    result, _second = benchmark_runs
    assert set(result) == {
        "schema_version", "label", "seed", "score", "passed",
        "scenarios", "limitations",
    }
    assert result["schema_version"] == 2
    assert isinstance(result["label"], str) and result["label"]
    assert result["seed"] == 1234
    assert isinstance(result["passed"], bool)
    assert isinstance(result["score"], float)
    assert 0.0 <= result["score"] <= 1.0
    assert isinstance(result["scenarios"], list)
    assert len(result["scenarios"]) == 6
    for scenario in result["scenarios"]:
        assert set(scenario) == {"name", "passed", "score", "details"}
        assert isinstance(scenario["name"], str)
        assert isinstance(scenario["passed"], bool)
        assert isinstance(scenario["score"], float)
        assert isinstance(scenario["details"], dict)
    limitations = result["limitations"]
    assert isinstance(limitations, list) and len(limitations) >= 5
    assert all(isinstance(item, str) and item for item in limitations)
    joined = " ".join(limitations).lower()
    assert "loopback" in joined
    assert "browser" in joined
    assert "fixture" in joined
    assert "real" in joined
    assert "camoufox" in joined
    assert "proxy" in joined
    assert json.loads(json.dumps(result, sort_keys=True)) == result


def test_probe_live_waf_reports_passive_and_blocking_signals():
    lab = LocalWafLab(seed=1234)
    try:
        ok = probe_live_waf(lab.base + "/ok", use_browser=False)
        assert ok["status"] == 200
        assert "waf_detected" in ok["canary_signals"]
        assert ok["waf_vendor"] == "cloudflare"
        assert ok["browser_used"] is False

        blocked = probe_live_waf(lab.base + "/challenge", use_browser=False)
        assert blocked["status"] == 403
        assert "waf_blocking" in blocked["canary_signals"]
        assert blocked["waf_state"] == "blocked"
        assert blocked["waf_blocked"] is True
        assert blocked["handoff"] is None
    finally:
        lab.close()


def test_cli_waf_bench_json_output(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lasr", "waf-bench", "--json"])
    cli.main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert payload["schema_version"] == 2
    assert payload["score"] == 1.0


def test_cli_waf_live_json_output(monkeypatch, capsys):
    lab = LocalWafLab(seed=1234)
    try:
        monkeypatch.setattr(sys, "argv", [
            "lasr", "waf-live", "--url", lab.base + "/ok",
            "--no-browser", "--json"])
        cli.main()
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == 200
        assert payload["waf_vendor"] == "cloudflare"
    finally:
        lab.close()
