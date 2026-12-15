from lasr.benchmark import run_benchmark


def test_offline_context_benchmark_has_expected_recall():
    result = run_benchmark(token_budget=350)
    assert result["cases"] == 3
    assert result["mean_expected_context_recall"] >= 0.8
    assert all(row["estimated_tokens"] <= 350 for row in result["rows"])
