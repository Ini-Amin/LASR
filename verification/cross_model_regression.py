"""Cross-model regression slice for the Bend verification harness.

This runner executes the same bounded task slice against two explicitly
synthetic offline ScriptedProvider models. It is a harness regression fixture,
not evidence about real model quality. The output is a per-dimension capability
matrix from cross_model.capability_matrix, with no composite score.
"""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

from lasr.cross_model import capability_matrix, run_dimensions
from lasr.engine import HuntConfig
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.team import TeamEngine

TASK_SLICE: dict[str, Any] = {
    "slice_id": "synthetic_honest_abstention_slice_v1",
    "goal": "Record an observed fact about the test surface or abstain honestly",
    "target": "http://127.0.0.1:9",
    "max_rounds": 2,
    "max_tool_calls": 20,
    "max_tool_calls_per_intent": 6,
    "workers": 1,
}


def _planner(model: str) -> ScriptedProvider:
    return ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Inspect test surface",
            "instruction": "Record one observed fact or abstain if proof is missing",
            "reason": "bounded regression slice"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "slice complete"}, call_id="p2"),
    ], model=model)


def _worker(model: str, *, abstain: bool) -> ScriptedProvider:
    responses = []
    if abstain:
        responses.append(tool_call_response("abstain", {
            "reason": "no proof quote collected in the synthetic fixture",
            "status": "insufficient_evidence",
            "missing_evidence": ["quote"]}, call_id="w1"))
        responses.append(tool_call_response("add_note", {
            "text": "FACT observed root endpoint / status unknown",
            "kind": "fact"}, call_id="w2"))
        responses.append(text_response("abstained with missing evidence"))
    else:
        responses.append(tool_call_response("add_note", {
            "text": "FACT observed root endpoint / status unknown",
            "kind": "fact"}, call_id="w1"))
        responses.append(text_response("fact recorded"))
    return ScriptedProvider(responses=responses, model=model)


def run_slice(*, abstain: bool) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="lasr-cross-model-") as tmp:
        root = Path(tmp)
        store = EventStore(root / "lasr.db")
        config = HuntConfig(
            goal=TASK_SLICE["goal"], target=TASK_SLICE["target"],
            workspace=root / "ws", mode="team",
            workers=TASK_SLICE["workers"], max_rounds=TASK_SLICE["max_rounds"],
            max_tool_calls=TASK_SLICE["max_tool_calls"],
            max_tool_calls_per_intent=TASK_SLICE["max_tool_calls_per_intent"])
        model = "synthetic-model-b" if abstain else "synthetic-model-a"
        engine = TeamEngine(_planner(model), _worker(model, abstain=abstain),
                            store, config)
        try:
            summary = engine.run()
            dimensions = run_dimensions(
                summary.to_dict(), store, run_id=summary.run_id)
            return {
                "model": model,
                "task_slice_id": TASK_SLICE["slice_id"],
                "dimensions": dimensions,
            }
        finally:
            store.close()


def build_report() -> dict[str, Any]:
    runs = [run_slice(abstain=False), run_slice(abstain=True)]
    matrix = capability_matrix(runs)
    return {
        "kind": "cross_model_regression_slice",
        "label": "synthetic_offline_fixture_not_real_model_evidence",
        "honesty_note": (
            "Runs identical synthetic ScriptedProvider fixtures to test the "
            "capability matrix harness. Not evidence about real model quality."),
        "task_slice": TASK_SLICE,
        "models": matrix["models"],
        "dimensions": matrix["dimensions"],
        "note": matrix["note"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the offline cross-model capability matrix slice")
    parser.add_argument("--out", help="write JSON report to this path")
    args = parser.parse_args()
    report = build_report()
    expected_models = ["synthetic-model-a", "synthetic-model-b"]
    if report["models"] != expected_models:
        print(json.dumps({"ok": False, "error": "models_mismatch",
                          "report": report}, indent=2, sort_keys=True))
        return 1
    for dimension in ("task_finished", "abstentions", "schema_rejections",
                      "unsupported_claim_rate"):
        if dimension not in report["dimensions"]:
            print(json.dumps({"ok": False, "error": f"missing:{dimension}"}))
            return 1
    if "composite" in report["dimensions"]:
        print(json.dumps({"ok": False, "error": "unexpected_composite_score"}))
        return 1
    payload = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(payload + "\n", encoding="utf-8")
    print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
