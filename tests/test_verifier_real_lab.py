"""Contract tests for the real frozen-lab SQLi verifier evaluation.

The network test is opt-in because it starts no infrastructure itself. Set
LASR_REAL_LAB=1 and provide an import path containing lab_tls_ca_file support.
"""
from __future__ import annotations

import importlib.util
import inspect
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from lasr.exploit_payloads import generate_payloads

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "evaluate_verifier", ROOT / "scripts" / "evaluate_verifier.py"
)
assert SPEC and SPEC.loader
EVAL = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = EVAL
SPEC.loader.exec_module(EVAL)


def test_official_label_reader_does_not_need_servlet_source(tmp_path: Path) -> None:
    labels = tmp_path / "expectedresults-1.2.csv"
    labels.write_text(
        "# test name,category,real vulnerability,cwe\n"
        "BenchmarkTest00025,sqli,false,89\n"
        "BenchmarkTest00026,sqli,true,89\n"
    )
    # Deliberately no src/main/java tree: selecting the directed case must not
    # turn into raw SQL/source-guided payload selection.
    case = EVAL.read_official_label(labels)
    assert case["test_id"] == "BenchmarkTest00026"
    assert case["expected_vulnerable"] is True
    assert case["category"] == "sqli"
    assert case["cwe"] == 89
    assert case["target_java_source_read"] is False


def test_invocation_is_direct_scoped_https_and_uses_lab_ca() -> None:
    ca = "/tmp/lasr-owasp-tls/ca-bundle.pem"
    kwargs = EVAL._invocation(ca)
    signature = inspect.signature(EVAL.verifier.verify_sqli)
    assert kwargs["lab_tls_ca_file"] == ca
    assert kwargs["url"] == EVAL.TARGET_URL
    assert kwargs["parameter"] == "BenchmarkTest00026"
    assert kwargs["run_scope"] == kwargs["intent_scope"] == EVAL.SCOPE
    assert kwargs["method"] == "GET"
    assert kwargs["inject_in"] == "query"
    assert "payload_package" not in kwargs
    assert EVAL.TARGET_URL.startswith("https://localhost:8443/")
    # After parent integration this parameter is part of the actual callable.
    # Keeping this conditional lets the old checkout fail as unclassified, not
    # as a fake network success.
    if "lab_tls_ca_file" in signature.parameters:
        assert signature.parameters["lab_tls_ca_file"].kind is inspect.Parameter.KEYWORD_ONLY


def test_catalog_is_compared_but_not_misreported_as_consumed() -> None:
    entries = generate_payloads("sqli", delay=0.5)["payloads"]
    comparison = EVAL._catalog_comparison(entries)
    assert comparison["sqli_entry_count"] == len(comparison["queried_sql_ids"])
    assert comparison["overlap_is_not_consumption_evidence"] is True
    if not comparison["verifier_or_generator_imports_attack_catalog"]:
        assert comparison["live_explicit_package_evaluation_performed"] is False
        assert "built-in generator" in comparison["reason"]
        assert EVAL._catalog_comparison(entries)["exact_payload_overlap"] == (
            comparison["exact_payload_overlap"]
        )
    explicit = EVAL._catalog_comparison(entries, payload_package_supplied=True)
    assert explicit["live_explicit_package_evaluation_performed"] is True


def test_failed_readiness_remains_unclassified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("test-only-not-used-by-mocked-readiness")
    monkeypatch.setattr(EVAL, "load_directed_case", lambda _root: {
        "test_id": "BenchmarkTest00026", "expected_vulnerable": True,
    })
    monkeypatch.setattr(EVAL, "inspect_frozen_container", lambda _name: {
        "name": "lasr-owasp-frozen", "running": True,
    })
    monkeypatch.setattr(EVAL, "_readiness", lambda *_args: {
        "ready": False,
        "attempts": [{"attempt": 1, "status": 500, "body_sha256": "bad"}],
    })
    called = False

    def forbidden(**_kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        raise AssertionError("verifier must not run after failed readiness")

    monkeypatch.setattr(EVAL.verifier, "verify_sqli", forbidden)
    report = EVAL.evaluate(ca_file=str(ca), benchmark_root=tmp_path)
    assert called is False
    assert report["status"] == "unclassified"
    assert report["valid_measurement"] is False
    assert report["invocation_executed"] is False
    assert "verifier_result" not in report
    assert "outcome" not in report["case"]
    assert len(report["unclassified"]) == 1
    assert report["integration_blockers"]


def validate_real_report(report: dict[str, Any]) -> None:
    assert report["status"] == "completed", json.dumps(
        report["integration_blockers"], indent=2
    )
    assert report["valid_measurement"] is True
    assert report["invocation_executed"] is True
    assert report["function"]["module"] == "lasr.exploit_verifier"
    assert report["function"]["qualname"] == "verify_sqli"
    assert report["function"]["lab_tls_ca_file_supported"] is True
    assert report["case"]["test_id"] == "BenchmarkTest00026"
    assert report["case"]["expected_vulnerable"] is True
    assert report["case"]["source_commit"] == EVAL.EXPECTED_SOURCE_COMMIT
    assert report["readiness"]["ready"] is True
    assert all(report["validation"].values()), report["validation"]
    assert report["invocation"]["callable"] == "lasr.exploit_verifier.verify_sqli"
    assert report["invocation"]["kwargs"]["lab_tls_ca_file"] == EVAL.DEFAULT_CA
    assert report["frozen_container"]["image_id"].startswith("sha256:")
    assert report["frozen_container"]["benchmark_commit"] == EVAL.EXPECTED_SOURCE_COMMIT

    result = report["verifier_result"]
    assert result["mode"] == "sqli"
    assert result["parameter"] == "BenchmarkTest00026"
    assert result["confirmed"] is True
    assert result["finding_count"] == len(result["findings"]) == 1
    assert result["signals"] == ["error_based"]
    finding = result["findings"][0]
    assert finding["check"] == "sqli_error_based"
    assert finding["confirmed"] is True
    assert finding["payload"] == "'"
    assert finding["cwe"] == ["CWE-89"]

    chain = report["request_chain"]
    assert chain[0]["role"] == "baseline"
    assert chain[0]["response"]["status"] == 200
    assert len(chain) == 17  # baseline + 11 returned probes + five NULL controls
    assert len(result["probes"]) == 11
    assert result["probes"][0]["probe"] == "sqli.error.0"
    assert result["probes"][0]["signal"] == "sql_error_signature"
    assert result["probes"][0]["status"] == 500
    for item in chain[1:]:
        assert item["request"]["run_scope"] == EVAL.SCOPE
        assert item["request"]["intent_scope"] == EVAL.SCOPE
        assert item["request"]["lab_tls_ca_file"] == EVAL.DEFAULT_CA
        assert item["request"]["url"].startswith("https://localhost:8443/")
    # First confirmed error stops only the error stage. The later data/timing
    # paths fail here; they are not converted into TN/FN or negative controls.
    assert "sqli.error.5" in report["candidate_selection"]["unrequested_candidates"]
    time_probe = next(p for p in result["probes"] if p["probe"] == "sqli.time")
    assert time_probe["status"] == 500
    assert time_probe["delta_ms"] < time_probe["threshold_ms"]
    union_probes = [p for p in result["probes"] if p["probe"].startswith("sqli.union.")]
    assert len(union_probes) == 5
    assert all(p["status"] == 500 for p in union_probes)
    assert not any(f["check"] == "sqli_union_dump" for f in result["findings"])
    assert not any(f["check"] == "sqli_time_based" for f in result["findings"])
    assert report["false_positive_measurement"]["performed"] is False
    assert "precision" in report["metrics_not_computed"]
    assert "recall" in report["metrics_not_computed"]


@pytest.mark.skipif(
    os.environ.get("LASR_REAL_LAB") != "1",
    reason="opt-in localhost frozen-lab integration test",
)
def test_actual_verify_sqli_frozen_lab(tmp_path: Path) -> None:
    report = EVAL.evaluate(readiness_wait_seconds=30.0)
    (tmp_path / "actual-result.json").write_text(json.dumps(report, indent=2))
    validate_real_report(report)


@pytest.mark.skipif(
    os.environ.get("LASR_REAL_LAB_REPORT") is None,
    reason="set LASR_REAL_LAB_REPORT to validate a previously captured actual run",
)
def test_captured_actual_result_contract() -> None:
    report = json.loads(Path(os.environ["LASR_REAL_LAB_REPORT"]).read_text())
    validate_real_report(report)
