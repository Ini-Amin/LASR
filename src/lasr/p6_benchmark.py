"""Deterministic offline measurement harness for P6 context quality.

Reports retrieval recall, stale-context exclusion, mandatory-context
retention, selected context size and latency on a synthetic fixture. Metrics
are explicitly synthetic/offline: they exercise the local pipeline and are
not claims about an external benchmark or live model quality.
"""
from __future__ import annotations

import statistics
import time
from typing import Any

from .context import ContextCompiler
from .models import ContextItem
from .retrieval import HybridRetriever
from .runtime_context import compile_state_buckets
from .tokenizers import CallableTokenizer, CharacterHeuristicTokenizer


def _fixture() -> tuple[list[ContextItem], list[ContextItem], set[str]]:
    relevant: list[ContextItem] = []
    for index in range(8):
        tag = f"u{index}"
        relevant.append(ContextItem(
            item_id=f"relevant-{index}", category="fact",
            content=(
                f"FACT admin endpoint /admin/{index} tls certificate audit "
                f"{tag}a {tag}b {tag}c {tag}d {tag}e {tag}f {tag}g {tag}h"),
            relevance=0.9, freshness=0.9, confidence=0.85,
            provenance_refs=(f"event:{index}",)))
    stale: list[ContextItem] = []
    for index in range(4):
        stale.append(ContextItem(
            item_id=f"stale-{index}", category="fact",
            content=f"FACT admin endpoint /admin/old/{index} tls obsolete",
            relevance=1.0, freshness=0.1, confidence=0.9,
            source_revision="rev-old", current_revision="rev-new",
            provenance_refs=(f"event:old-{index}",)))
    mandatory = ContextItem(
        item_id="constraint-root", category="constraint",
        content="MANDATORY scope constraint admin endpoint tls audit",
        relevance=1.0, freshness=1.0, confidence=1.0, mandatory=True,
        provenance_refs=("scope:1",))
    # High-base decoys that fit the full budget without a retriever, forcing
    # the compile budget to bind and making retrieval scores load-bearing.
    noise = []
    for index in range(34):
        filler = " ".join(f"z{index}x{token}" for token in range(13))
        noise.append(ContextItem(
            item_id=f"noise-{index}", category="note",
            content=f"misc {filler}",
            relevance=1.0, freshness=1.0, confidence=1.0))
    expected = {item.item_id for item in relevant}
    return [*relevant, *stale, mandatory, *noise], stale, expected


def run_p6_benchmark(*, iterations: int = 50, token_budget: int = 900) -> dict[str, Any]:
    """Run the synthetic offline retrieval/context benchmark."""
    if iterations < 1:
        raise ValueError("iterations must be positive")
    items, stale_items, expected = _fixture()
    query = "admin endpoint tls certificate audit"
    retriever = HybridRetriever()
    tokenizer = CharacterHeuristicTokenizer()
    compiler = ContextCompiler(tokenizer=tokenizer)
    sel_times: list[float] = []
    last_plan = None
    for _ in range(iterations):
        started = time.perf_counter()
        hits = retriever.retrieve(query, items, limit=len(items))
        scores = {hit.item_id: hit.score for hit in hits}
        last_plan = compiler.compile(items, token_budget, retrieval_scores=scores)
        sel_times.append((time.perf_counter() - started) * 1000.0)
    assert last_plan is not None
    selected_ids = {item.item_id for item in last_plan.selected}
    stale_ids = {item.item_id for item in stale_items}
    recalled = len(expected & selected_ids) / len(expected)
    # Empty retrieval scores exercise the same compiler without retriever
    # signal; a healthy fixture must not still recover every relevant item.
    baseline_plan = compiler.compile(items, token_budget, {})
    baseline_ids = {item.item_id for item in baseline_plan.selected}
    recalled_without = len(expected & baseline_ids) / len(expected)
    buckets = {
        "facts": [{"id": f"f{i}", "text": f"fact {i} admin endpoint tls" + " detail" * 20}
                  for i in range(12)],
        "delta": [{"id": "d1", "text": "delta mandatory admin endpoint"}],
    }
    selected_buckets, _findings, original_stats = compile_state_buckets(
        buckets, [], char_budget=300, mandatory_buckets={"delta"},
        tokenizer=tokenizer)
    exact = CallableTokenizer("synthetic-word-count",
                              lambda text: len(text.split()))
    _selected_exact, _findings_exact, exact_stats = compile_state_buckets(
        buckets, [], char_budget=300, mandatory_buckets={"delta"},
        tokenizer=exact)
    ordered = sorted(sel_times)
    p95_index = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
    return {
        "label": "synthetic-offline",
        "iterations": iterations,
        "dataset_items": len(items),
        "relevant_items": len(expected),
        "token_budget": token_budget,
        "retrieval_recall": round(recalled, 4),
        "no_retrieval_recall": round(recalled_without, 4),
        "retrieval_ablation": {
            "with_retrieval_recall": round(recalled, 4),
            "without_retrieval_recall": round(recalled_without, 4),
            "delta": round(recalled - recalled_without, 4),
        },
        "stale_optional_selected": len(selected_ids & stale_ids),
        "mandatory_retained": "constraint-root" in selected_ids,
        "selected_items": len(last_plan.selected),
        "selected_tokens": last_plan.estimated_tokens,
        "tokenizer": last_plan.tokenizer_name,
        "tokenizer_exact": last_plan.tokenizer_exact,
        "latency_ms_mean": round(statistics.mean(sel_times), 4),
        "latency_ms_p95": round(ordered[p95_index], 4),
        "compaction_buckets": {
            "mandatory_delta_retained": len(selected_buckets["delta"]) == 1,
            "over_budget_warned": original_stats["over_budget"],
            "selected": original_stats["selected"],
            "omitted": original_stats["omitted"],
            "tokenizer": original_stats["tokenizer"],
            "exact_tokenizer_name": exact_stats["tokenizer"],
            "exact_tokenizer_exact": exact_stats["tokenizer_exact"],
        },
        "limitations": [
            "synthetic fixture and local offline measurement only",
            "char/4 approximations are labeled and not billed as exact tokens",
            "no live model or semantic embedding model was used",
        ],
    }
