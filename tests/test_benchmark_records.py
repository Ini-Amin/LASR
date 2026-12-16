"""Hermetic tests for local hash-chained benchmark records."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from lasr.benchmark import run_benchmark
from lasr.benchmark_records import (load_records, record_benchmark,
                                    verify_records)


def test_records_chain_and_verify(tmp_path):
    path = tmp_path / "records.jsonl"
    first = record_benchmark(run_benchmark(350), path, label="synthetic",
                             notes="first", commit="a" * 40)
    second = record_benchmark(run_benchmark(250), path, label="offline",
                              notes="second", commit="b" * 40)
    assert first["prev_hash"] == "0" * 64
    assert second["prev_hash"] == first["record_hash"]
    assert first["kind"] == "lasr-context-retrieval-v1"
    report = verify_records(path)
    assert report == {"valid": True, "records": 2, "errors": []}
    assert len(load_records(path)) == 2


def test_tampered_record_fails_verification(tmp_path):
    path = tmp_path / "records.jsonl"
    record_benchmark({"benchmark": "demo", "score": 1}, path, commit="")
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["result"]["score"] = 99
    path.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
    report = verify_records(path)
    assert report["valid"] is False
    assert any("result_sha256" in error for error in report["errors"])


def test_record_redacts_operator_secrets_and_rejects_bad_label(tmp_path, monkeypatch):
    monkeypatch.setenv("LASR_LLM_API_KEY", "supersecretvalue123")
    path = tmp_path / "records.jsonl"
    record = record_benchmark(
        {"benchmark": "demo", "note": "key is supersecretvalue123"},
        path, label="offline", commit="")
    assert "supersecretvalue123" not in json.dumps(record)
    assert "[REDACTED]" in record["result"]["note"]
    assert verify_records(path)["valid"] is True
    with pytest.raises(ValueError):
        record_benchmark({"benchmark": "demo"}, path, label="official")


def test_cli_benchmark_record_and_verify(tmp_path):
    path = tmp_path / "cli-records.jsonl"
    subprocess.run(
        [sys.executable, "-m", "lasr.cli", "benchmark", "--record", str(path),
         "--label", "synthetic", "--notes", "cli"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    verify = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "benchmark-records", "verify", str(path)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert json.loads(verify.stdout)["valid"] is True
    listed = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "benchmark-records", "list", str(path)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert len(json.loads(listed.stdout)) == 1
