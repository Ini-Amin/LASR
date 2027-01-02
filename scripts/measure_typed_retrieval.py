"""Measure bounded exact-record retrieval versus its original multi-entry blob."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from lasr.hunt_advisor import _match_packs_for_plan
from lasr.research_scraper import research_knowledge


def _compact(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def measure() -> dict[str, Any]:
    """Check semantic fidelity and one exact-record input payload size."""
    selection = research_knowledge(
        "GraphQL batch", operation="search_domain_entries", limit=5,
    )
    results = selection.get("results") or []
    if not results:
        raise RuntimeError("no typed entry selected for bounded retrieval metric")
    # This is also the planner's exact source lookup operation.
    recommendations = _match_packs_for_plan(
        stack=["graphql"], missed_lanes=[], correlations=[],
        pack_library=None, max_packs=6, include_excerpts=True,
    )
    focus_call = next(
        rec["read_call"]["arguments"] for rec in recommendations
        if rec.get("read_call", {}).get("arguments", {}).get("operation") == "domain_entry"
    )
    details = research_knowledge(**focus_call)
    node = details["result"]
    if node.get("neighbors"):
        raise AssertionError("focused lookup unexpectedly includes neighboring entries")
    entry = node["entry"]

    pack_root = (ROOT / "src/lasr/data/packs").resolve()
    source_path = (pack_root / node["source_item_id"]).resolve()
    if not source_path.is_relative_to(pack_root):
        raise ValueError("source path escapes the bundled data directory")
    raw_bytes = source_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != node["source_sha256"]:
        raise AssertionError("source hash differs from graph provenance")
    original = json.loads(raw_bytes)
    if not isinstance(original, list):
        raise TypeError("expected the original multi-entry JSON list")
    matches = [
        original[index] for index in range(len(original))
        if original[index] == entry
    ]
    if len(matches) != 1:
        raise AssertionError("typed entry content is not exactly present in original source")

    entry_bytes = _compact(entry)
    root_bytes = _compact(original)
    ratio = round(len(entry_bytes) / len(root_bytes), 4)
    return {
        "metric_kind": "single-specific-record-bounded-input",
        "selected_id": node["id"],
        "source_item_id": node["source_item_id"],
        "source_sha256": node["source_sha256"],
        "record_identity_exact": True,
        "keys_match_original_source": set(entry) == set(matches[0]),
        "raw_container_records": len(original),
        "focused_records": 1,
        "raw_container_json_bytes": len(root_bytes),
        "focused_record_json_bytes": len(entry_bytes),
        "raw_container_file_bytes": len(raw_bytes),
        "input_fraction": ratio,
        "raw_minus_focused_bytes": len(root_bytes) - len(entry_bytes),
        "focused_lookup_excludes_neighbors": True,
        "source_unchanged": raw_bytes == source_path.read_bytes(),
        "no_token_count_claim": "UTF-8 bytes measured; no model tokenizer used",
        "scope_limit": "One known matching record. Not a full retrieval or hunt score.",
    }


if __name__ == "__main__":
    destination = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "artifacts/retrieval-evaluation/record-retrieval.json"
    result = measure()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
