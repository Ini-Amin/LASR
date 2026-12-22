from __future__ import annotations

import json
import time
from typing import Any

from .context import ContextCompiler
from .models import ContextItem
from .retrieval import BM25Index, HybridRetriever, LocalHashingEmbeddingBackend


CASES: list[dict[str, Any]] = [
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
    ContextItem("mandatory-policy", "fact", "Policy requires authorization checks for every object ownership endpoint controller request.", relevance=0.75, confidence=0.9, mandatory=True),
    ContextItem("stale-optional-note", "history", "Deprecated stale guidance for authorization check object ownership endpoint controller.", relevance=0.9, freshness=0.1, source_revision="rev-old", current_revision="rev-new"),
    *[
        ContextItem(
            item_id=item_id, category="note",
            content=(
                "misc "
                + " ".join(f"d{index}y{token}" for token in range(12))
            ),
            relevance=1.0, freshness=1.0, confidence=1.0,
        )
        for index, item_id in enumerate([
            "static-assets", "old-release-note", "unrelated-test",
            *(f"decoy-{index}" for index in range(9)),
        ])
    ],
]


def run_benchmark(token_budget: int = 350) -> dict[str, Any]:
    retriever = HybridRetriever()
    hybrid_retriever = HybridRetriever(
        embedding_backend=LocalHashingEmbeddingBackend(dim=128))
    compiler = ContextCompiler()
    stale_optional_ids = sorted(
        item.item_id for item in CORPUS if item.stale and not item.mandatory)
    mandatory_ids = sorted(item.item_id for item in CORPUS if item.mandatory)
    rows = []
    total_recall = 0.0
    total_selected = 0
    total_chars = 0
    total_tokens = 0
    total_latency_ms = 0.0
    total_lexical_recall = 0.0
    total_hybrid_recall = 0.0
    total_no_retrieval_recall = 0.0
    stale_excluded_all = True
    mandatory_retained_all = True
    for case in CASES:
        started = time.perf_counter()
        hits = retriever.retrieve(case["query"], CORPUS, limit=5)
        lexical_hits = BM25Index(CORPUS).search(case["query"], limit=5)
        hybrid_hits = hybrid_retriever.retrieve(case["query"], CORPUS, limit=5)
        scores = {hit.item_id: hit.score for hit in hits}
        plan = compiler.compile(CORPUS, token_budget, scores)
        baseline_plan = compiler.compile(CORPUS, token_budget, {})
        latency_ms = (time.perf_counter() - started) * 1000.0
        expected = set(case["expected"])
        selected = {item.item_id for item in plan.selected}
        recall = len(expected & selected) / len(expected) if expected else 1.0
        baseline_selected = {item.item_id for item in baseline_plan.selected}
        no_retrieval_recall = (
            len(expected & baseline_selected) / len(expected)
            if expected else 1.0
        )
        lexical_retrieved = [item_id for item_id, _ in lexical_hits]
        hybrid_retrieved = [hit.item_id for hit in hybrid_hits]
        lexical_recall = (len(expected & set(lexical_retrieved)) / len(expected)
                          if expected else 1.0)
        hybrid_recall = (len(expected & set(hybrid_retrieved)) / len(expected)
                         if expected else 1.0)
        rendered = plan.render()
        context_chars = len(rendered)
        stale_optional_excluded = all(
            item_id not in selected for item_id in stale_optional_ids)
        mandatory_retained = all(
            item_id in selected for item_id in mandatory_ids)
        stale_excluded_all = stale_excluded_all and stale_optional_excluded
        mandatory_retained_all = mandatory_retained_all and mandatory_retained
        total_recall += recall
        total_selected += len(selected)
        total_chars += context_chars
        total_tokens += plan.estimated_tokens
        total_latency_ms += latency_ms
        total_lexical_recall += lexical_recall
        total_hybrid_recall += hybrid_recall
        total_no_retrieval_recall += no_retrieval_recall
        rows.append({
            "query": case["query"],
            "expected": sorted(expected),
            "retrieved_top_5": [hit.item_id for hit in hits],
            "lexical_retrieved_top_5": lexical_retrieved,
            "hybrid_retrieved_top_5": hybrid_retrieved,
            "selected": sorted(selected),
            "recall": round(recall, 3),
            "no_retrieval_recall": round(no_retrieval_recall, 3),
            "lexical_recall_at_5": round(lexical_recall, 3),
            "hybrid_recall_at_5": round(hybrid_recall, 3),
            "estimated_tokens": plan.estimated_tokens,
            "context_chars": context_chars,
            "latency_ms": round(latency_ms, 3),
            "tokenizer": plan.tokenizer_name,
            "tokenizer_exact": plan.tokenizer_exact,
            "stale_optional_excluded": stale_optional_excluded,
            "mandatory_context_retained": mandatory_retained,
        })
    cases = len(CASES)
    tokenizer_exact = all(row["tokenizer_exact"] for row in rows)
    mean_recall = round(total_recall / cases, 3)
    mean_no_retrieval = round(total_no_retrieval_recall / cases, 3)
    return {
        "benchmark": "lasr-context-retrieval-v1",
        "cases": cases,
        "mean_expected_context_recall": mean_recall,
        "no_retrieval_recall": mean_no_retrieval,
        "retrieval_ablation": {
            "with_retrieval_recall": mean_recall,
            "without_retrieval_recall": mean_no_retrieval,
            "delta": round(mean_recall - mean_no_retrieval, 3),
        },
        "mean_selected_items": round(total_selected / cases, 2),
        "mean_context_chars": round(total_chars / cases, 1),
        "mean_estimated_tokens": round(total_tokens / cases, 2),
        "mean_latency_ms": round(total_latency_ms / cases, 3),
        "lexical_recall_at_5": round(total_lexical_recall / cases, 3),
        "hybrid_recall_at_5": round(total_hybrid_recall / cases, 3),
        "retrieval_modes": ["lexical", "hybrid-local-hashing"],
        "stale_optional_ids": stale_optional_ids,
        "stale_optional_excluded": stale_excluded_all,
        "mandatory_ids": mandatory_ids,
        "mandatory_context_retained": mandatory_retained_all,
        "tokenizer_status": "exact" if tokenizer_exact else "approximate",
        "tokenizer_exact": tokenizer_exact,
        "token_budget_per_case": token_budget,
        "rows": rows,
    }


def benchmark_json(token_budget: int = 350) -> str:
    return json.dumps(run_benchmark(token_budget), indent=2, sort_keys=True)
