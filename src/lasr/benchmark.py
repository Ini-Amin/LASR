from __future__ import annotations

import json
from typing import Any

from .context import ContextCompiler
from .models import ContextItem
from .retrieval import HybridRetriever


CASES = [
    {"query": "authorization check object ownership endpoint controller",
     "expected": ["authz-controller", "ownership-fact"]},
    {"query": "SQL query construction parameterized database access",
     "expected": ["query-builder", "db-access"]},
    {"query": "password reset token expiration account recovery",
     "expected": ["reset-handler", "token-policy"]},
]

CORPUS = [
    ContextItem("authz-controller", "code", "The profile controller checks the authenticated principal before returning an object.", relevance=0.95, confidence=0.9),
    ContextItem("ownership-fact", "evidence", "A recorded test fixture maps profile ownership to the current principal.", relevance=0.9, confidence=0.95),
    ContextItem("query-builder", "code", "The repository builds SQL statements with bound parameters for search filters.", relevance=0.95, confidence=0.9),
    ContextItem("db-access", "code", "Database access is routed through the query repository and its parameter binding helper.", relevance=0.9, confidence=0.9),
    ContextItem("reset-handler", "code", "The account recovery handler issues a password reset token and validates it on use.", relevance=0.95, confidence=0.9),
    ContextItem("token-policy", "fact", "Password reset tokens have an expiry timestamp and a single-use state.", relevance=0.9, confidence=0.95),
    ContextItem("static-assets", "asset", "The frontend serves static CSS and image assets.", relevance=0.4),
    ContextItem("old-release-note", "history", "An old release note describes a deprecated dashboard theme.", relevance=0.1, freshness=0.2),
    ContextItem("unrelated-test", "test", "A unit test covers date formatting in the calendar widget.", relevance=0.1),
]


def run_benchmark(token_budget: int = 350) -> dict[str, Any]:
    retriever = HybridRetriever()
    compiler = ContextCompiler()
    rows = []
    total_recall = 0.0
    total_selected = 0
    for case in CASES:
        hits = retriever.retrieve(case["query"], CORPUS, limit=5)
        scores = {hit.item_id: hit.score for hit in hits}
        plan = compiler.compile(CORPUS, token_budget, scores)
        expected = set(case["expected"])
        selected = {item.item_id for item in plan.selected}
        recall = len(expected & selected) / len(expected) if expected else 1.0
        total_recall += recall
        total_selected += len(selected)
        rows.append({
            "query": case["query"],
            "expected": sorted(expected),
            "retrieved_top_5": [hit.item_id for hit in hits],
            "selected": sorted(selected),
            "recall": round(recall, 3),
            "estimated_tokens": plan.estimated_tokens,
            "tokenizer": plan.tokenizer_name,
            "tokenizer_exact": plan.tokenizer_exact,
        })
    return {
        "benchmark": "lasr-context-retrieval-v1",
        "cases": len(CASES),
        "mean_expected_context_recall": round(total_recall / len(CASES), 3),
        "mean_selected_items": round(total_selected / len(CASES), 2),
        "token_budget_per_case": token_budget,
        "rows": rows,
    }


def benchmark_json(token_budget: int = 350) -> str:
    return json.dumps(run_benchmark(token_budget), indent=2, sort_keys=True)
