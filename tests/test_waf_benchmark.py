"""Tests for the local WAF and pentest benchmark."""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

from lasr import cli
from lasr.waf_benchmark import LocalWafLab, run_waf_benchmark


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get(url: str, headers: dict[str, str] | None = None):
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with _opener().open(request, timeout=5) as response:
            return response.status, dict(response.headers), response.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read().decode("utf-8", "replace")


def test_waf_lab_enforces_challenge_and_clearance_cookie():
    lab = LocalWafLab(seed=1234)
    try:
        status, headers, body = _get(lab.base + "/challenge")
        assert status == 403
        assert headers.get("cf-mitigated") == "challenge"
        assert "Attention Required" in body

        status, _headers, _body = _get(
            lab.base + "/challenge",
            {"Cookie": "cf_clearance=wrong-value"})
        assert status == 403

        status, _headers, body = _get(
            lab.base + "/challenge",
            {"Cookie": lab.clearance_cookie})
        assert status == 200
        assert "cleared" in body
    finally:
        lab.close()


def test_waf_lab_rate_limit_returns_retry_after_once():
    lab = LocalWafLab(seed=1234)
    try:
        status, headers, _body = _get(lab.base + "/api/items/limited")
        assert status == 429
        assert headers.get("Retry-After") == "2"
        status, _headers, body = _get(lab.base + "/api/items/limited")
        assert status == 200
        assert '"limited"' in body
    finally:
        lab.close()


def test_benchmark_deterministic_and_all_local_scenarios_pass():
    first = run_waf_benchmark(seed=1234)
    second = run_waf_benchmark(seed=1234)
    assert first == second
    assert first["passed"] is True
    assert first["score"] == 1.0
    names = [scenario["name"] for scenario in first["scenarios"]]
    assert names == [
        "waf_state_recovery",
        "rate_limit_backoff",
        "recon_surface",
        "access_control_playbook",
    ]
    assert all(scenario["passed"] is True for scenario in first["scenarios"])
    details = {scenario["name"]: scenario["details"]
               for scenario in first["scenarios"]}
    waf = details["waf_state_recovery"]
    assert waf["rungs"] == [
        "reduce_rate", "tls_impersonate", "browser_handoff"]
    assert waf["handoff_required"] is True
    assert waf["replay_status"] == 200
    assert waf["replay_state"] == "cleared"
    assert waf["clearance_cached"] is True
    assert waf["clearance_cached_event"] is True
    rate = details["rate_limit_backoff"]
    assert rate["first_status"] == 429
    assert rate["final_status"] == 200
    assert rate["retries"] == 1
    assert rate["retry_after_seconds"] == 2.0
    assert rate["delay_seconds"] == 2.0
    assert rate["sleep_calls"] == [2.0]
    recon = details["recon_surface"]
    assert recon["precision"] == 1.0
    assert recon["recall"] == 1.0
    assert recon["false_positives"] == 0
    assert recon["false_negatives"] == 0
    assert recon["expected_count"] == recon["found_count"]
    playbook = details["access_control_playbook"]
    assert playbook["playbook"] == "access-control-compare"
    assert playbook["steps_run"] == 3
    assert playbook["anonymous_status"] == 401
    assert playbook["authenticated_status"] == 200
    assert playbook["identity_diff_different"] is True


def test_benchmark_json_schema_stable_and_limitations_explicit():
    result = run_waf_benchmark(seed=1234)
    assert set(result) == {
        "schema_version", "label", "seed", "score", "passed",
        "scenarios", "limitations",
    }
    assert result["schema_version"] == 1
    assert isinstance(result["label"], str) and result["label"]
    assert result["seed"] == 1234
    assert isinstance(result["passed"], bool)
    assert isinstance(result["score"], float)
    assert 0.0 <= result["score"] <= 1.0
    assert isinstance(result["scenarios"], list)
    assert len(result["scenarios"]) == 4
    for scenario in result["scenarios"]:
        assert set(scenario) == {"name", "passed", "score", "details"}
        assert isinstance(scenario["name"], str)
        assert isinstance(scenario["passed"], bool)
        assert isinstance(scenario["score"], float)
        assert isinstance(scenario["details"], dict)
    limitations = result["limitations"]
    assert isinstance(limitations, list) and len(limitations) >= 4
    assert all(isinstance(item, str) and item for item in limitations)
    joined = " ".join(limitations).lower()
    assert "loopback" in joined
    assert "browser" in joined
    assert "fixture" in joined
    assert "real" in joined
    assert json.loads(json.dumps(result, sort_keys=True)) == result


def test_cli_waf_bench_json_output(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lasr", "waf-bench", "--json"])
    cli.main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert payload["schema_version"] == 1
    assert payload["score"] == 1.0
