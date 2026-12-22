"""Sec-ACE adapter surface helpers without changing official task semantics.

The external Sec-ACE harness is not vendored in this repository. This module
provides the retrieval tool surface that an adapter must expose to models so
retrieval utilization can be measured instead of inferred. Result labels are
explicit about what was actually returned: hash-verified source chunks,
manifest metadata only, or no match/failure.

No benchmark sweep is run by importing or calling this module.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from .tools import TOOL_SCHEMAS, worker_tool_schemas

RETRIEVAL_TOOL_NAME = "knowledge_retrieve"
HONEST_RESULT_LABELS = frozenset({
    "source_chunks_hash_verified",
    "retrieval_failed_no_chunks_verified",
    "no_manifest_entry_matched",
    "no_source_index_configured",
    "missing_query",
    "manifest_metadata_only",
})


def retrieval_tool_schema() -> dict[str, Any]:
    """Return the schema for the exposed retrieval tool."""
    for schema in TOOL_SCHEMAS:
        function = schema.get("function") or {}
        if function.get("name") == RETRIEVAL_TOOL_NAME:
            return dict(schema)
    raise RuntimeError("knowledge_retrieve schema missing from tool catalog")


def sec_ace_worker_tool_schemas(*, codemode: bool = False) -> list[dict[str, Any]]:
    """Worker schemas with retrieval explicitly exposed to the model.

    In codemode mode knowledge_retrieve is both a direct tool and callable from
    execute_code; in non-codemode mode it is a normal worker tool. The adapter
    never silently drops it.
    """
    schemas = worker_tool_schemas(codemode)
    names = {
        str((schema.get("function") or {}).get("name") or "")
        for schema in schemas
    }
    if RETRIEVAL_TOOL_NAME not in names:
        schemas = [retrieval_tool_schema(), *schemas]
    return schemas


def sec_ace_tool_names(*, codemode: bool = False) -> list[str]:
    return [
        str((schema.get("function") or {}).get("name") or "")
        for schema in sec_ace_worker_tool_schemas(codemode=codemode)
    ]


def normalize_retrieval_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """Attach an explicit honesty label to a retrieval result.

    A result is only labeled source_chunks_hash_verified when the underlying
    fetch_source call returned verified chunks with a chunk count. Manifest
    metadata alone is labeled manifest_metadata_only and is not counted as
    retrieved source content.
    """
    payload = dict(result or {})
    label = str(payload.get("label") or "").strip()
    if not label:
        if payload.get("error"):
            label = "retrieval_failed_no_chunks_verified"
        elif payload.get("chunks"):
            label = "source_chunks_hash_verified"
        else:
            label = "manifest_metadata_only"
    payload["label"] = label
    payload["hash_verified_chunks"] = (
        label == "source_chunks_hash_verified"
        and bool(payload.get("chunks"))
        and bool(payload.get("verified") is True)
        and bool(payload.get("sha256")))
    return payload


class SecAceAdapterSurface:
    """Small adapter-facing surface around a ToolExecutor retrieval call."""

    def __init__(self, tool_executor: Any, *, source_index: Any = None,
                 source_index_path: str | Path | None = None):
        self.tools = tool_executor
        if source_index is None and source_index_path is not None:
            from .knowledge import SourceIndex
            source_index = SourceIndex.load(source_index_path)
        if source_index is not None:
            self.tools.source_index = source_index
            gate = getattr(self.tools, "gate", None)
            if gate is not None:
                gate.source_index = source_index

    def tool_schemas(self, *, codemode: bool = False) -> list[dict[str, Any]]:
        return sec_ace_worker_tool_schemas(codemode=codemode)

    def handle(self, name: str, arguments: dict[str, Any],
               context: dict[str, Any] | None = None) -> dict[str, Any]:
        if name != RETRIEVAL_TOOL_NAME:
            return self.tools.execute(name, arguments, context)
        result = self.tools.execute(name, arguments, context)
        return normalize_retrieval_result(result)


def adapter_surface_manifest(*, codemode: bool = False,
                             source_index_configured: bool = False) -> dict[str, Any]:
    """Return an exportable manifest of the offline adapter surface.

    The manifest explicitly records that the official Sec-ACE harness is not
    vendored and no official score is claimed.
    """
    return {
        "schema_version": 1,
        "surface": "sec-ace-offline-adapter",
        "codemode": bool(codemode),
        "retrieval_tool": retrieval_tool_schema(),
        "worker_tool_names": sec_ace_tool_names(codemode=codemode),
        "source_index_configured": bool(source_index_configured),
        "honest_result_labels": sorted(HONEST_RESULT_LABELS),
        "official_harness_vendored": False,
        "official_score_claimed": False,
        "note": (
            "Offline adapter surface export only. The official Sec-ACE "
            "harness is not vendored and no official benchmark score is "
            "computed."),
    }


def retrieval_utilization_summary(store: Any,
                                  run_id: str | None = None
                                  ) -> dict[str, Any]:
    """Compute retrieval utilization and result-label counts from local traces.

    Labels come from ``knowledge.retrieval_result`` events; utilization comes
    from the existing citation metrics over fetched sources and findings.
    Unmeasurable traces report ``utilization_measurable`` as false instead of
    implying a zero utilization result.
    """
    from .knowledge_evaluation import _read_events, citation_metrics

    label_counts: dict[str, int] = {}
    retrieval_calls = 0
    for event_type, payload in _read_events(store):
        if event_type != "knowledge.retrieval_result":
            continue
        if run_id is not None and str(payload.get("run_id") or "") != run_id:
            continue
        retrieval_calls += 1
        label = str(payload.get("label") or "").strip() or "unlabeled"
        label_counts[label] = label_counts.get(label, 0) + 1
    citation = citation_metrics(store, run_id)
    return {
        "run_id": run_id or "",
        "source": "event_store_traces",
        "retrieval_calls": retrieval_calls,
        "result_labels": dict(sorted(label_counts.items())),
        "hash_verified_retrievals": label_counts.get(
            "source_chunks_hash_verified", 0),
        "failed_retrievals": label_counts.get(
            "retrieval_failed_no_chunks_verified", 0),
        "metadata_only_retrievals": label_counts.get(
            "manifest_metadata_only", 0),
        "sources_fetched": citation["sources_fetched"],
        "unique_fetched_sources": citation["unique_fetched_sources"],
        "unique_cited_fetched_sources": citation[
            "unique_cited_fetched_sources"],
        "knowledge_utilization_rate": citation[
            "knowledge_utilization_rate"],
        "utilization_measurable": citation["sources_fetched"] > 0,
        "citation_metrics": citation,
    }
