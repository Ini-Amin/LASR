from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .context import ContextCompiler
from .models import ContextItem, ContextPlan


class ReplayMismatch(AssertionError):
    pass


def write_context_replay(path: str | Path, *, query: str, items: list[ContextItem],
                         plan: ContextPlan, retrieval_scores: dict[str, float] | None = None,
                         diversity_lambda: float = 0.78) -> Path:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "query": query,
        "token_budget": plan.token_budget,
        "tokenizer_name": plan.tokenizer_name,
        "tokenizer_exact": plan.tokenizer_exact,
        "diversity_lambda": diversity_lambda,
        "items": [asdict(item) for item in items],
        "retrieval_scores": retrieval_scores or {},
        "expected": {
            "selected_ids": [x.item_id for x in plan.selected],
            "omitted_ids": list(plan.omitted_ids),
            "estimated_tokens": plan.estimated_tokens,
            "over_budget": plan.over_budget,
            "warnings": list(plan.warnings),
        },
    }
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return destination


def replay_context(path: str | Path, compiler: ContextCompiler) -> ContextPlan:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if payload.get("schema_version") != 1:
        raise ValueError("unsupported context replay schema")
    if payload.get("tokenizer_name") != compiler.tokenizer.name:
        raise ValueError(f"tokenizer mismatch: record={payload.get('tokenizer_name')}, runtime={compiler.tokenizer.name}")
    if bool(payload.get("tokenizer_exact")) != bool(compiler.tokenizer.exact):
        raise ValueError("tokenizer exactness mismatch")
    if float(payload.get("diversity_lambda", 0.78)) != compiler.diversity_lambda:
        raise ValueError("context diversity configuration mismatch")
    items = []
    for raw in payload["items"]:
        raw["depends_on"] = tuple(raw.get("depends_on", ()))
        raw["provenance_refs"] = tuple(raw.get("provenance_refs", ()))
        items.append(ContextItem(**raw))
    plan = compiler.compile(items, int(payload["token_budget"]), payload.get("retrieval_scores", {}))
    expected = payload["expected"]
    actual = {
        "selected_ids": [x.item_id for x in plan.selected],
        "omitted_ids": list(plan.omitted_ids),
        "estimated_tokens": plan.estimated_tokens,
        "over_budget": plan.over_budget,
        "warnings": list(plan.warnings),
    }
    if actual != expected:
        raise ReplayMismatch(f"context replay differs: expected={expected!r}, actual={actual!r}")
    return plan
