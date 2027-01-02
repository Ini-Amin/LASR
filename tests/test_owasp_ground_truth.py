from pathlib import Path

import pytest

from scripts.owasp_benchmark_score import (
    Evidence,
    GroundTruthCase,
    load_ground_truth,
    score_ground_truth,
)

BENCHMARK_ROOT = Path("/tmp/benchmark-java")


def _truth():
    return {
        "labels_sha256": "a" * 64,
        "cases": [
            GroundTruthCase("BenchmarkTest00001", "sqli", True, 89, "/sqli-00/BenchmarkTest00001"),
            GroundTruthCase("BenchmarkTest00002", "sqli", False, 89, "/sqli-00/BenchmarkTest00002"),
            GroundTruthCase("BenchmarkTest00003", "xss", True, 79, "/xss-00/BenchmarkTest00003"),
        ],
    }


def test_exact_class_evidence_score_and_negatives():
    report = score_ground_truth(_truth(), [
        Evidence("BenchmarkTest00001", True, "sqli", "1" * 64),
        Evidence("BenchmarkTest00002", False, "", ""),
        Evidence("BenchmarkTest00003", True, "sqli", "3" * 64),
    ])
    assert (report["tp"], report["fp"], report["fn"], report["tn"]) == (1, 1, 1, 1)
    assert report["class_mismatches"] == ["BenchmarkTest00003"]
    assert report["unclassified"] == 0


def test_evidence_required_and_unknown_id_rejected():
    with pytest.raises(ValueError, match="evidence"):
        score_ground_truth(_truth(), [Evidence("BenchmarkTest00001", True, "sqli", "na")])
    with pytest.raises(ValueError, match="unknown"):
        score_ground_truth(_truth(), [Evidence("BenchmarkTest99999", False, "", "")])


def test_absence_of_observations_not_a_fake_success():
    report = score_ground_truth(_truth(), [])
    assert report["tp"] == report["tn"] == 0
    assert report["unclassified"] == 3
    assert len(report["errors"]) == 3


@pytest.mark.skipif(not BENCHMARK_ROOT.is_dir(), reason="official OWASP target not cloned")
def test_official_labels_and_servlet_routes_validate():
    truth = load_ground_truth(BENCHMARK_ROOT)
    assert truth["count"] == 2740
    assert truth["labels_sha256"] != ""
    assert len({x.category for x in truth["cases"]}) >= 10
    assert all(x.route.endswith(x.test_id) for x in truth["cases"])
