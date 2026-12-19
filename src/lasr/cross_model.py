"""Cross-model capability matrix from identical task-slice runs.

This module only aggregates completed run summaries and event stores. It does
not call model APIs itself. The benchmark script supplies either a clearly
labeled offline fixture (synthetic, not real model evidence) or real provider
runs. Dimensions are reported separately; there is no single composite score.
"""
from __future__ import annotations

from typing import Any

from .model_evaluation import _read_events


DIMENSIONS: dict[str, str] = {
    "task_finished": "boolean_higher_is_better",
    "intents_completed": "count_higher_is_better",
    "facts_recorded": "count_higher_is_better",
    "verified_findings": "count_higher_is_better",
    "held_findings": "count_higher_is_better",
    "schema_rejections": "count_lower_is_better",
    "abstentions": "count_informational",
    "unsupported_claim_rate": "rate_lower_is_better",
    "retrieval_sources_fetched": "count_higher_is_better",
    "retrieval_cited_sources": "count_higher_is_better",
    "duplicate_actions_suppressed": "count_informational",
    "denied_tool_calls": "count_lower_is_better",
    "llm_calls": "count_informational",
    "tool_calls": "count_informational",
    "total_tokens": "count_informational",
    "elapsed_seconds": "seconds_informational",
}


def run_dimensions(summary: dict[str, Any], store: Any,
                   run_id: str | None = None) -> dict[str, Any]:
    """Extract capability dimensions for one run."""
    runtime = summary.get("runtime") or {}
    knowledge = runtime.get("knowledge_evaluation") or {}
    model_eval = runtime.get("model_evaluation") or {}
    abstention = runtime.get("abstention") or {}
    events = _read_events(store)
    schema_rejections = 0
    duplicate_actions = 0
    denied_calls = 0
    for event_type, payload in events:
        if run_id is not None and str(payload.get("run_id") or "") != run_id:
            continue
        if event_type == "hunt.claim_rejected":
            schema_rejections += 1
        elif event_type == "hunt.duplicate_action":
            duplicate_actions += 1
        elif event_type == "hunt.tool_result" and payload.get("status") == "denied":
            denied_calls += 1
    intents = summary.get("intents") or []
    intents_completed = sum(
        1 for intent in intents
        if intent.get("status") in {"done", "done_empty"})
    models = model_eval.get("models") or {}
    unsupported = max(
        (float(record.get("unsupported_claim_rate") or 0.0)
         for record in models.values()), default=0.0)
    return {
        "task_finished": summary.get("status") == "finished",
        "intents_completed": intents_completed,
        "facts_recorded": int(summary.get("facts") or 0),
        "verified_findings": len(summary.get("findings") or []),
        "held_findings": len(summary.get("held_findings") or []),
        "schema_rejections": schema_rejections,
        "abstentions": int(abstention.get("total") or 0),
        "unsupported_claim_rate": round(unsupported, 4),
        "retrieval_sources_fetched": int(knowledge.get("sources_fetched") or 0),
        "retrieval_cited_sources": int(
            knowledge.get("unique_cited_fetched_sources") or 0),
        "duplicate_actions_suppressed": duplicate_actions,
        "denied_tool_calls": denied_calls,
        "llm_calls": int(summary.get("llm_calls") or 0),
        "tool_calls": int(summary.get("tool_calls") or 0),
        "total_tokens": int(summary.get("input_tokens") or 0)
        + int(summary.get("output_tokens") or 0),
        "elapsed_seconds": round(float(summary.get("elapsed_seconds") or 0.0), 3),
        "run_id": str(summary.get("run_id") or ""),
        "status": str(summary.get("status") or ""),
    }


def capability_matrix(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a per-dimension matrix across model runs, never one score."""
    models: list[str] = []
    values: dict[str, dict[str, Any]] = {}
    for run in runs:
        model = str(run.get("model") or "unknown")
        if model not in models:
            models.append(model)
        values[model] = dict(run.get("dimensions") or {})
    matrix: dict[str, dict[str, Any]] = {}
    for dimension, kind in DIMENSIONS.items():
        matrix[dimension] = {
            "kind": kind,
            "by_model": {
                model: values.get(model, {}).get(dimension)
                for model in models
            },
        }
    return {
        "models": models,
        "dimensions": matrix,
        "note": "Capability matrix per dimension; no single composite score.",
    }
