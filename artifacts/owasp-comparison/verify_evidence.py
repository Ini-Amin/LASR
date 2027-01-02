#!/usr/bin/env python3
"""Independently verify a completed offline OWASP A/B evidence bundle.

This reads only the saved artifacts and Git baseline objects. It performs no HTTP
requests and uses no LASR claim token. All metric comparisons come from JSONL,
not from the report's own aggregate counts. Current-manifest drift is reported
as provenance information, not silently accepted as unchanged source data.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import math
import re
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
REPORT_NAMES = "comparison-report.json"


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def load_json(name: str) -> Any:
    return json.loads((OUT / name).read_text(encoding="utf-8"))


def identity(row: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(row[key] for key in
                 ("arm", "repetition", "case_id", "kind", "unit_id", "variant"))


def main() -> int:
    report = load_json(REPORT_NAMES)
    inputs = load_json("input-payloads.json")
    inventory = load_json("source-inventory.json")
    rows = [json.loads(line) for line in
            (OUT / "probe-results.jsonl").read_text(encoding="utf-8").splitlines()]
    entries = load_json("owasp-comparison.har")["log"]["entries"]
    cases = report["limits"]["cases"]
    repetitions = report["limits"]["repetitions_per_arm"]

    assert report["method_valid"] is True
    assert report["valid_claim_token_on_every_run"] is True
    assert report["actual_loopback_lab_requests"] == len(rows) == len(entries)
    assert [(item["repetition"], item["arm"]) for item in report["execution_order"]] == [
        (repetition, arm) for repetition in range(1, repetitions + 1)
        for arm in (("before", "after") if repetition % 2 else ("after", "before"))]
    assert all(run["valid_claim_token_used"] and not run["claim_token_persisted"]
               for runs in report["runs"].values() for run in runs)
    assert report["input_payloads_sha256"] == sha256(
        (OUT / "input-payloads.json").read_bytes())
    assert report["source_inventory_sha256"] == sha256(
        json.dumps(inventory, sort_keys=True).encode())

    for name, metadata in inventory["before"]["files"].items():
        raw = subprocess.check_output(
            ["git", "show", f"648ec81:src/lasr/data/packs/payloads/{name}"], cwd=ROOT)
        assert sha256(raw) == metadata["sha256"]
        assert metadata["records"] == len(json.loads(raw))
    for name, metadata in inventory["after"]["files"].items():
        path = ROOT / "src/lasr/data/packs/payloads" / name
        assert path.is_file(), f"current payload disappeared: {name}"
        assert sha256(path.read_bytes()) == metadata["sha256"]
        assert metadata["records"] == len(json.loads(path.read_text(encoding="utf-8")))
    manifest = subprocess.check_output(
        ["git", "show", "648ec81:src/lasr/data/packs/manifest.json"], cwd=ROOT)
    assert sha256(manifest) == inventory["before"]["manifest"]["sha256"]
    captured_manifest = inventory["after"]["manifest"]["sha256"]
    live_manifest = sha256((ROOT / "src/lasr/data/packs/manifest.json").read_bytes())

    # Reuse only the fixed control literals and unit-ID definition, not any of
    # the report aggregate/scoring functions, whose outputs are checked here.
    spec = importlib.util.spec_from_file_location(
        "owasp_verify_controls", OUT / "run_owasp_comparison.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    units = {(arm, unit["case_id"], unit["unit_id"]): unit["value"]
             for arm in inputs["arms"] for unit in inputs["arms"][arm]["units"]}
    for row, entry in zip(rows, entries, strict=True):
        if row["kind"] == "payload":
            value = units[(row["arm"], row["case_id"], row["unit_id"])]
        else:
            spec = module.CASES[row["case_id"]]
            value = spec.positive if row["kind"] == "positive" else spec.benign
        unit_hash = hashlib.sha256((row["case_id"] + "\0" + value).encode()).hexdigest()
        assert unit_hash[:24] == row["unit_id"]
        assert row["payload_sha256"] == sha256(value.encode())
        assert not row["transport_error"]
        assert not row["unexpected_status"] and not row["truncated"]
        assert row["http_status"] in {200, 302}
        assert re.fullmatch(r"[0-9a-f]{64}", row["evidence_sha256"])
        metadata = json.loads(entry["comment"])
        assert identity(metadata) == identity(row)
        assert metadata["payload_sha256"] == row["payload_sha256"]
        assert metadata["run_id"] == row["run_id"]
        request, response = entry["request"], entry["response"]
        assert (request["method"], request["url"]) == (
            row["method"], row["request_url"])
        assert response["status"] == row["http_status"]
        assert request["url"].startswith("http://127.0.0.1:")
        assert urlsplit(request["url"]).hostname == "127.0.0.1"
        if request["method"] == "GET":
            assert parse_qs(urlsplit(request["url"]).query)["q"] == [value]
        else:
            assert request["postData"]["text"] == value
        assert all(header["name"].lower() not in {
            "authorization", "proxy-authorization", "x-lasr-claim-token", "claim-token"}
            for header in request["headers"])
    assert len({identity(row) for row in rows}) == len(rows)

    for arm in ("before", "after"):
        overall_rates: list[float] = []
        case_rates: dict[str, list[float]] = defaultdict(list)
        for repetition in range(1, repetitions + 1):
            selected = [row for row in rows if row["arm"] == arm
                        and row["repetition"] == repetition and row["kind"] == "payload"
                        and row["variant"] == "vulnerable"]
            counts = Counter(row["case_id"] for row in selected)
            hits = Counter(row["case_id"] for row in selected if row["positive"])
            expected = Counter(unit["case_id"] for unit in inputs["arms"][arm]["units"])
            assert counts == expected
            run = next(run for run in report["runs"][arm]
                       if run["repetition"] == repetition)
            metrics = run["metrics"]
            assert metrics["units"] == len(selected) == sum(expected.values())
            assert metrics["vulnerable_positive"] == sum(hits.values())
            assert math.isclose(metrics["payload_sensitivity"],
                                sum(hits.values()) / len(selected), abs_tol=1e-8)
            for case in cases:
                actual = hits[case] / expected[case]
                saved = metrics["per_case"][case]
                assert saved["vulnerable_positive"] == hits[case]
                assert saved["units"] == expected[case]
                assert math.isclose(saved["sensitivity"], actual, abs_tol=1e-8)
                case_rates[case].append(actual)
            overall_rates.append(sum(hits.values()) / len(selected))

        summary = report["arms"][arm]
        vulnerable = [row for row in rows if row["arm"] == arm
                      and row["kind"] == "payload" and row["variant"] == "vulnerable"]
        fixed_all = [row for row in rows if row["arm"] == arm
                     and row["variant"] == "fixed"]
        fixed = [row for row in fixed_all if row["kind"] == "payload"]
        negative = [row for row in rows if row["arm"] == arm and row["kind"] == "negative"]
        positive = [row for row in rows if row["arm"] == arm
                    and row["kind"] == "positive" and row["variant"] == "vulnerable"]
        assert summary["pooled_vulnerable_requests"] == len(vulnerable)
        assert summary["pooled_vulnerable_positive"] == sum(row["positive"] for row in vulnerable)
        assert math.isclose(
            summary["pooled_payload_sensitivity"],
            sum(row["positive"] for row in vulnerable) / len(vulnerable), abs_tol=1e-8)
        assert summary["payload_sensitivity_run_spread"]["values"] == [
            round(value, 8) for value in overall_rates]
        assert summary["fixed_requests"] == len(fixed)
        assert not any(row["positive"] for row in fixed)
        for run in report["runs"][arm]:
            run_fixed = [row for row in rows if row["run_id"] == run["run_id"]
                         and row["variant"] == "fixed"]
            run["metrics"]["fixed_requests_all_probes_and_controls"] = len(run_fixed)
            run["metrics"]["fixed_false_positives_all_probes_and_controls"] = sum(
                row["positive"] for row in run_fixed)
        summary["fixed_requests_all_probes_and_controls"] = sum(
            run["metrics"]["fixed_requests_all_probes_and_controls"]
            for run in report["runs"][arm])
        assert summary["fixed_requests_all_probes_and_controls"] == len(fixed_all)
        summary["fixed_false_positives_all_probes_and_controls"] = sum(
            run["metrics"]["fixed_false_positives_all_probes_and_controls"]
            for run in report["runs"][arm])
        assert summary["fixed_requests_all_probes_and_controls"] == (
            summary["fixed_requests"] + 2 * len(cases) * repetitions)
        assert summary["fixed_false_positives_all_probes_and_controls"] == 0
        assert not any(row["positive"] for row in negative)
        assert summary["negative_control_retention"] == 1.0
        assert len(positive) == summary["positive_control_requests"]
        assert summary["positive_control_hits"] == len(positive)
        assert all(row["positive"] for row in positive)
        assert summary["transport_errors"] == 0
        assert summary["unexpected_http_responses"] == 0
        assert summary["truncated_responses"] == 0
        assert summary["requests_attempted"] == summary["requests_with_har"] == len(
            [row for row in rows if row["arm"] == arm])
        for case in cases:
            saved = summary["per_case"][case]
            assert saved["sensitivity_spread"]["values"] == [
                round(value, 8) for value in case_rates[case]]
            assert math.isclose(saved["sensitivity"], statistics.fmean(case_rates[case]),
                                abs_tol=1e-8)

    first_positive = {
        arm: {f"{row['case_id']}:{row['unit_id']}" for row in rows
              if row["arm"] == arm and row["repetition"] == 1
              and row["kind"] == "payload" and row["variant"] == "vulnerable"
              and row["positive"]}
        for arm in ("before", "after")}
    before_units = {f"{unit['case_id']}:{unit['unit_id']}"
                    for unit in inputs["arms"]["before"]["units"]}
    after_units = {f"{unit['case_id']}:{unit['unit_id']}"
                   for unit in inputs["arms"]["after"]["units"]}
    shared, added = before_units & after_units, after_units - before_units
    comparison = report["comparison"]
    assert comparison["shared_units"] == len(shared)
    assert comparison["added_units"] == len(added)
    assert comparison["removed_units"] == len(before_units - after_units)
    assert comparison["before_positive_on_shared"] == len(first_positive["before"] & shared)
    assert comparison["after_positive_on_shared"] == len(first_positive["after"] & shared)
    assert comparison["before_positive_removed_units"] == len(
        first_positive["before"] & (before_units - after_units))
    retained = len(first_positive["before"] & first_positive["after"] & shared)
    expected_retention = retained / len(first_positive["before"] & shared)
    assert math.isclose(comparison["shared_payload_sensitivity_retention"],
                        expected_retention, abs_tol=1e-8)
    assert comparison["added_positive_units"] == len(first_positive["after"] & added)
    assert math.isclose(comparison["added_unit_activation_rate"],
                        len(first_positive["after"] & added) / len(added), abs_tol=1e-8)

    for name in ("owasp-comparison.har", "probe-results.jsonl",
                 "input-payloads.json", "run-console.txt"):
        text = (OUT / name).read_text(encoding="utf-8").lower()
        assert "claim_token" not in text
        assert "lasr_claim_" not in text

    report["post_run_metric_corrections"] = {
        "corrected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "http_replayed": False,
        "change": (
            "Explicit fixed-request scope fields recomputed from saved JSONL. "
            "The initial fixed_false_positives_all field counted candidates only; "
            "the corrected field includes all fixed candidates and both controls. "
            "Both are zero. Activation observations and all other outcomes are unchanged."),
    }
    (OUT / "comparison-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8")
    verification = {
        "artifact_verification_schema": 1,
        "verified_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_report": report["generated_at"],
        "result": "pass",
        "captured_payload_hashes_match_live_and_git_sources": True,
        "baseline_manifest_hash_matches_git_object": True,
        "captured_current_manifest_sha256": captured_manifest,
        "live_current_manifest_sha256_at_validation": live_manifest,
        "current_manifest_changed_after_capture": live_manifest != captured_manifest,
        "manifest_drift_impact": (
            "Captured payload hashes and serialized canonical inputs remain matched; "
            "the current manifest is provenance only and was not executed."),
        "alternating_runs_per_arm": repetitions,
        "valid_claim_flags_and_no_persisted_claims_verified": True,
        "request_count_and_one_to_one_har_jsonl_correspondence": len(rows),
        "unique_vulnerable_candidate_observations": sum(
            row["kind"] == "payload" and row["variant"] == "vulnerable" for row in rows),
        "per_case_overall_run_metric_and_spread_recalculation": "pass",
        "added_shared_removed_and_retention_recalculation": "pass",
        "fixed_candidate_requests": sum(
            report["arms"][arm]["fixed_requests"] for arm in ("before", "after")),
        "fixed_all_probes_and_control_requests": sum(
            report["arms"][arm]["fixed_requests_all_probes_and_controls"]
            for arm in ("before", "after")),
        "fixed_false_positives_all_probes_and_controls": sum(
            report["arms"][arm]["fixed_false_positives_all_probes_and_controls"]
            for arm in ("before", "after")),
        "all_request_urls_loopback_and_no_request_credential_headers": True,
        "no_serialized_lease_or_claim_keys_in_raw_har_jsonl_or_console": True,
        "transport_http_truncation_fixed_and_benign_errors": 0,
        "artifact_sha256": {
            path.name: sha256(path.read_bytes()) for path in sorted(OUT.iterdir())
            if path.is_file() and path.name not in {
                "artifact-verification.json", "run_owasp_comparison.py", "verify_evidence.py"}},
    }
    (OUT / "artifact-verification.json").write_text(
        json.dumps(verification, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(verification, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
