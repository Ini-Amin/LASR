"""Regression tests for the standalone offline OWASP A/B evidence harness."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest


REPO = Path(__file__).resolve().parents[1]
MODULE_PATH = REPO / "artifacts/owasp-comparison/run_owasp_comparison.py"
SPEC = importlib.util.spec_from_file_location("owasp_comparison_benchmark", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
owasp = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = owasp
SPEC.loader.exec_module(owasp)


def test_canonical_values_use_one_policy_for_paths_and_declared_decoding():
    record = {
        "payload": "/vulnerabilities/xss_r?name=%3Cscript%3Ealert(1)%3C/script%3E",
        "encoding": "url",
    }
    assert owasp.canonical_value(record, "xss") == "<script>alert(1)</script>"

    double_encoded = {"payload": "%252F%252Fexample.invalid", "encoding": "double-url"}
    assert owasp.canonical_value(double_encoded, "open_redirect") == "//example.invalid"

    # A path without a recognized sink parameter is not cherry-picked into a hit.
    local_path = {"payload": "/api/all-users/", "encoding": "none"}
    assert owasp.canonical_value(local_path, "open_redirect") == "/api/all-users/"


@pytest.mark.parametrize("case_id", list(owasp.CASES))
@pytest.mark.parametrize("variant", ["vulnerable", "fixed"])
def test_every_case_has_distinct_positive_and_benign_controls(case_id, variant):
    spec = owasp.CASES[case_id]
    observations = {}
    for kind, value in (("positive", spec.positive), ("negative", spec.benign)):
        status, _media, body, headers = owasp.simulate(case_id, variant, value, 12345)
        expected = owasp._template_results(value) if (
            case_id == "ssti" and variant == "vulnerable") else []
        observation = {
            "status": status,
            "body": body,
            "response_headers": headers,
            "_expected_template_results": json.dumps(expected, sort_keys=True),
        }
        observations[kind] = owasp.response_is_positive(case_id, observation, 12345)
    assert observations["positive"] is (variant == "vulnerable")
    assert observations["negative"] is False


def test_run_metrics_retain_positive_candidates_by_case():
    units = [owasp.PayloadUnit(case_id, "candidate") for case_id in ("xss", "sqli")]
    rows = [{
        "case_id": unit.case_id,
        "variant": "vulnerable",
        "kind": "payload",
        "positive": True,
        "transport_error": "",
        "unexpected_status": False,
        "truncated": False,
        "latency_ms": 1,
    } for unit in units]
    metrics = owasp._run_metrics(units, rows, ["xss", "sqli"])
    assert metrics["vulnerable_positive"] == 2
    assert metrics["per_case"]["xss"] == {
        "units": 1, "vulnerable_positive": 1, "sensitivity": 1.0}
    assert metrics["per_case"]["sqli"] == {
        "units": 1, "vulnerable_positive": 1, "sensitivity": 1.0}


def test_fixed_control_positive_is_included_in_false_positive_metric():
    # A deliberate oracle leak on the fixed endpoint must invalidate the method.
    row = {
        "case_id": "xss", "variant": "fixed", "kind": "positive",
        "positive": True, "transport_error": "", "unexpected_status": False,
        "truncated": False, "latency_ms": 1,
    }
    metrics = owasp._run_metrics([], [row], ["xss"])
    assert metrics["fixed_requests"] == 0
    assert metrics["fixed_requests_all_probes_and_controls"] == 1
    assert metrics["fixed_false_positives_all_probes_and_controls"] == 1


def test_alternating_real_harness_runs_are_reproducible_and_emit_evidence(tmp_path):
    output = tmp_path / "evidence"
    selected = list(owasp.CASES)
    report = owasp.run_comparison(
        REPO, output, runs=2, cases=selected, max_per_case=2)

    assert report["benchmark"] == "lasr-owasp-payload-ab-v1"
    assert report["method_valid"] is True
    for runs in report["runs"].values():
        for run in runs:
            metrics = run["metrics"]
            assert sum(case["units"] for case in metrics["per_case"].values()) == metrics["units"]
            assert sum(case["vulnerable_positive"] for case in metrics["per_case"].values()) == metrics["vulnerable_positive"]
    assert report["valid_claim_token_on_every_run"] is True
    assert report["claim_tokens_in_artifacts"] is False
    assert report["limits"]["repetitions_per_arm"] == 2
    assert [(item["repetition"], item["arm"]) for item in report["execution_order"]] == [
        (1, "before"), (1, "after"), (2, "after"), (2, "before")]
    assert report["baseline"]["commit"] == "648ec81"
    assert set(report["source_record_counts"]["before"]) == set(selected)

    for arm in ("before", "after"):
        summary = report["arms"][arm]
        assert summary["runs"] == 2
        assert summary["transport_errors"] == 0
        assert summary["unexpected_http_responses"] == 0
        assert summary["truncated_responses"] == 0
        assert summary["fixed_false_positives_all_probes_and_controls"] == 0
        assert summary["fixed_requests_all_probes_and_controls"] == (
            summary["fixed_requests"] + 4 * len(selected))
        assert summary["negative_control_retention"] == 1.0
        assert summary["positive_control_hits"] == summary["positive_control_requests"]
        assert summary["payload_sensitivity_run_spread"]["spread"] == 0
        for case_id in selected:
            case = summary["per_case"][case_id]
            assert case["sensitivity_spread"]["spread"] == 0
            assert case["sensitivity"] is not None
            assert 0 <= case["sensitivity"] <= 1

    rows = [json.loads(line) for line in
            (output / "probe-results.jsonl").read_text().splitlines()]
    assert len(rows) == sum(
        report["arms"][arm]["requests_attempted"] for arm in ("before", "after"))
    assert all(row["evidence_sha256"] for row in rows)
    har = json.loads((output / "owasp-comparison.har").read_text())
    assert len(har["log"]["entries"]) == sum(
        report["arms"][arm]["requests_with_har"] for arm in ("before", "after"))
    assert all(entry["request"]["url"].startswith("http://127.0.0.1:")
               for entry in har["log"]["entries"])
    assert all("claim" not in entry["request"] for entry in har["log"]["entries"])

    # The checked-in result shape is valid JSON and the baseline was obtained
    # from git rather than silently comparing HEAD to the same working files.
    saved = json.loads((output / "comparison-report.json").read_text())
    assert saved["comparison"] == report["comparison"]
    inventory = json.loads((output / "source-inventory.json").read_text())
    assert inventory["baseline_commit"] == "648ec81"
    assert inventory["after"]["file_count"] > inventory["before"]["file_count"]
    assert inventory["before"]["manifest"]["sha256"] != inventory["after"]["manifest"]["sha256"]
    inputs = json.loads((output / "input-payloads.json").read_text())
    assert inputs["arms"]["before"]["deduplicated_unit_count"] > 0
    assert inputs["arms"]["after"]["deduplicated_unit_count"] > 0
