from lasr.p6_benchmark import run_p6_benchmark


def test_p6_synthetic_benchmark_reports_honest_metrics():
    report = run_p6_benchmark(iterations=5, token_budget=900)
    assert report["label"] == "synthetic-offline"
    assert report["retrieval_recall"] > 0.5
    assert report["stale_optional_selected"] == 0
    assert report["mandatory_retained"] is True
    assert report["selected_tokens"] > 0
    assert report["tokenizer"] == "char/4-approx"
    assert report["compaction_buckets"]["mandatory_delta_retained"] is True
    assert report["compaction_buckets"]["exact_tokenizer_name"] == \
        "synthetic-word-count"
    assert report["limitations"]
