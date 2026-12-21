"""Hermetic tests for the local-lab hunt benchmark harness."""
from __future__ import annotations

import json
import subprocess
import sys

from lasr.benchmark_records import verify_records
from lasr.hunt_benchmark import run_hunt_benchmark
from lasr.llm import ScriptedProvider, text_response


def test_hunt_benchmark_baseline_solves_all_cases_with_proof_level_3():
    result = run_hunt_benchmark()
    assert result["benchmark"] == "lasr-hunt-benchmark-v1"
    baseline = result["baseline"]
    assert baseline["cases"] == 4
    assert baseline["true_positives"] == 4
    assert baseline["false_positives"] == 0
    assert baseline["false_negatives"] == 0
    assert baseline["precision"] == 1.0
    assert baseline["recall"] == 1.0
    assert baseline["f1"] == 1.0
    assert baseline["proof_level_3_plus"] == 4
    assert baseline["mean_proof_level"] >= 3.0
    assert baseline["tool_calls"] > 0
    assert baseline["lab_requests"] > 0
    rows = {row["case_id"]: row for row in baseline["rows"]}
    assert set(rows) == {
        "bola_profile", "broken_access_admin", "stateful_idor",
        "reflected_xss"}
    assert rows["stateful_idor"]["lab_requests"] >= 5
    assert rows["broken_access_admin"]["findings"][0]["matched"] is True
    assert "replay_request" in rows["bola_profile"]["findings"][0]
    assert result["live"] is None


def test_hunt_benchmark_can_limit_cases_and_run_live_provider():
    provider = ScriptedProvider(
        responses=[text_response("No additional findings.")],
        model="live-test-model")
    result = run_hunt_benchmark(
        live_provider=provider, case_ids=["bola_profile"], max_steps=2)
    assert result["cases"] == 1
    assert result["baseline"]["cases"] == 1
    assert result["baseline"]["resolved"] == 1
    assert result["live"] is not None
    assert result["live"]["cases"] == 1
    assert result["live"]["rows"][0]["case_id"] == "bola_profile"
    assert result["live"]["provider_model"] == "live-test-model"
    assert len(provider.calls) == 1


def test_cli_hunt_benchmark_records_and_verifies(tmp_path):
    records = tmp_path / "bench.jsonl"
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "hunt-benchmark",
         "--case", "reflected_xss", "--record", str(records),
         "--notes", "local lab baseline"],
        check=True, capture_output=True, text=True)
    result = json.loads(proc.stdout)
    assert result["baseline"]["resolved"] == 1
    report = verify_records(records)
    assert report["valid"] is True
    assert report["records"] == 1
