"""Tests for Sec-ACE retrieval exposure, cross-model matrix, and CLI evaluate."""
from __future__ import annotations

import hashlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr import cli
from lasr.cross_model import capability_matrix, run_dimensions
from lasr.engine import HuntConfig
from lasr.knowledge import SourceEntry, SourceIndex
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.sec_ace_adapter import (
    HONEST_RESULT_LABELS, SecAceAdapterSurface, normalize_retrieval_result,
    retrieval_tool_schema, sec_ace_tool_names, sec_ace_worker_tool_schemas)
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor


class _SourceLab:
    def __init__(self, files: dict[str, bytes]):
        self.files = files
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = lab.files.get(self.path, b"not found")
                self.send_response(200 if self.path in lab.files else 404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _index(lab: _SourceLab, *, wrong_hash: bool = False) -> SourceIndex:
    xss = lab.files["/xss.md"]
    return SourceIndex.from_entries([
        SourceEntry(
            name="xss_assessment",
            bug_class="xss",
            use="Test reflected and stored cross-site scripting in HTML contexts",
            when_used="input is reflected or stored in an HTML page",
            source_url=lab.base + "/xss.md",
            sha256=("0" * 64) if wrong_hash else _sha(xss),
            attribution="Example XSS reference"),
    ])


def _lab() -> _SourceLab:
    return _SourceLab({
        "/xss.md": (
            b"# Cross-site scripting\n\n"
            b"Reflect a harmless marker in HTML and script contexts to test XSS.\n\n"
            b"# Encoding\n\n"
            b"Check whether the output is HTML-encoded before claiming execution.\n"
        ),
    })


@pytest.fixture()
def target_server():
    class Handler(BaseHTTPRequestHandler):
        def _reply(self):
            payload = json.dumps({"ok": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _reply

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _events(store: EventStore, event_type: str) -> list[dict]:
    rows = store._db.execute(
        "SELECT payload_json FROM events WHERE event_type=? ORDER BY seq",
        (event_type,)).fetchall()
    return [json.loads(row[0]) for row in rows]


def test_sec_ace_adapter_exposes_retrieval_once_in_both_modes():
    schema = retrieval_tool_schema()
    assert schema["function"]["name"] == "knowledge_retrieve"
    for codemode in (False, True):
        schemas = sec_ace_worker_tool_schemas(codemode=codemode)
        names = sec_ace_tool_names(codemode=codemode)
        assert names.count("knowledge_retrieve") == 1
        assert len(schemas) == len(names)
        assert "knowledge_retrieve" in names


def test_normalize_retrieval_result_labels_only_verified_chunks():
    verified = normalize_retrieval_result({
        "name": "xss_assessment", "sha256": "a" * 64, "verified": True,
        "chunks": [{"text": "reflected marker"}]})
    assert verified["label"] == "source_chunks_hash_verified"
    assert verified["hash_verified_chunks"] is True
    assert set(HONEST_RESULT_LABELS) >= {verified["label"]}

    manifest_only = normalize_retrieval_result({"name": "xss_assessment"})
    assert manifest_only["label"] == "manifest_metadata_only"
    assert manifest_only["hash_verified_chunks"] is False

    failed = normalize_retrieval_result({"error": "no_source_match"})
    assert failed["label"] == "retrieval_failed_no_chunks_verified"
    assert failed["hash_verified_chunks"] is False

    forged = normalize_retrieval_result({
        "label": "source_chunks_hash_verified", "chunks": [{"text": "x"}],
        "verified": False, "sha256": "a" * 64})
    assert forged["hash_verified_chunks"] is False

    explicit = normalize_retrieval_result(
        {"label": "no_manifest_entry_matched", "error": "no_source_match"})
    assert explicit["label"] == "no_manifest_entry_matched"


def test_adapter_surface_calls_actual_retrieval_with_honest_labels(tmp_path):
    lab = _lab()
    try:
        store = EventStore(tmp_path / "lasr.db")
        tools = ToolExecutor(
            store=store, run_id="adapter-run",
            workspace=tmp_path / "ws",
            scope=HuntScope.build("http://127.0.0.1:9"),
            approval_mode="allow", source_index=_index(lab))
        surface = SecAceAdapterSurface(tools)
        result = surface.handle(
            "knowledge_retrieve",
            {"query": "reflected xss marker in html page", "bug_class": "xss",
             "max_chunks": 1},
            {"role": "worker", "intent_id": "i1", "model": "model-a"})
        assert result["label"] == "source_chunks_hash_verified"
        assert result["hash_verified_chunks"] is True
        assert result["chunk_count"] == 1
        results = _events(store, "knowledge.retrieval_result")
        assert len(results) == 1
        assert results[0]["retrieved"] is True
        assert results[0]["model"] == "model-a"
        assert results[0]["intent_id"] == "i1"
        fetched = _events(store, "knowledge.source_fetched")
        assert fetched[0]["model"] == "model-a"
        assert fetched[0]["chunk_sha256"]
        assert fetched[0]["chunk_chars"] == [len(
            str(fetched_chunk.get("text") if isinstance(fetched_chunk, dict)
                else fetched_chunk))
            for fetched_chunk in result["chunks"]]
        store.close()
    finally:
        lab.close()


def test_knowledge_retrieve_reports_missing_config_query_and_no_match(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(
        store=store, run_id="labels", workspace=tmp_path / "ws",
        scope=HuntScope.build("http://127.0.0.1:9"), approval_mode="allow")
    assert tools.execute("knowledge_retrieve", {"query": "xss"})["label"] == (
        "no_source_index_configured")
    store.close()

    lab = _lab()
    try:
        store = EventStore(tmp_path / "lasr2.db")
        tools = ToolExecutor(
            store=store, run_id="labels", workspace=tmp_path / "ws2",
            scope=HuntScope.build("http://127.0.0.1:9"),
            approval_mode="allow", source_index=_index(lab))
        assert tools.execute("knowledge_retrieve", {"query": "  "})["label"] == (
            "missing_query")
        miss = tools.execute("knowledge_retrieve", {"query": "zzzz qqqq"})
        assert miss["label"] == "no_manifest_entry_matched"
        events = _events(store, "knowledge.retrieval_result")
        assert events[-1]["retrieved"] is False
        assert events[-1]["selected"] == ""
        store.close()
    finally:
        lab.close()


def test_knowledge_retrieve_wrong_hash_is_labeled_failed(tmp_path):
    lab = _lab()
    try:
        store = EventStore(tmp_path / "lasr.db")
        tools = ToolExecutor(
            store=store, run_id="bad-hash", workspace=tmp_path / "ws",
            scope=HuntScope.build("http://127.0.0.1:9"),
            approval_mode="allow", source_index=_index(lab, wrong_hash=True))
        result = tools.execute("knowledge_retrieve",
                               {"query": "reflected xss in html page"})
        assert result["label"] == "retrieval_failed_no_chunks_verified"
        assert result["error"] == "hash_mismatch"
        events = _events(store, "knowledge.retrieval_result")
        assert events[-1]["retrieved"] is False
        assert events[-1]["label"] == "retrieval_failed_no_chunks_verified"
        store.close()
    finally:
        lab.close()


def test_capability_matrix_reports_dimensions_without_composite():
    runs = [
        {"model": "model-a", "dimensions": {
            "verified_findings": 2, "schema_rejections": 1,
            "task_finished": True}},
        {"model": "model-b", "dimensions": {
            "verified_findings": 0, "schema_rejections": 3,
            "task_finished": False}},
    ]
    matrix = capability_matrix(runs)
    assert matrix["models"] == ["model-a", "model-b"]
    assert "score" not in matrix
    assert matrix["dimensions"]["verified_findings"]["kind"] == (
        "count_higher_is_better")
    assert matrix["dimensions"]["verified_findings"]["by_model"] == {
        "model-a": 2, "model-b": 0}
    assert matrix["dimensions"]["schema_rejections"]["by_model"] == {
        "model-a": 1, "model-b": 3}
    assert "composite" not in matrix["dimensions"]
    assert "composite" in matrix["note"].lower()


def test_run_dimensions_counts_events_for_selected_run_only(tmp_path):
    store = EventStore(tmp_path / "matrix.db")
    try:
        for payload in (
            {"run_id": "r1", "tool": "record_finding"},
            {"run_id": "r2", "tool": "record_finding"},
            {"run_id": "r1", "tool": "add_intent"},
        ):
            store.append("hunt.claim_rejected", payload)
        store.append("hunt.duplicate_action", {"run_id": "r1", "tool": "read_file"})
        store.append("hunt.tool_result", {"run_id": "r1", "tool": "shell",
                                          "status": "denied"})
        store.append("hunt.tool_result", {"run_id": "r2", "tool": "shell",
                                          "status": "denied"})
        summary = {
            "run_id": "r1", "status": "finished",
            "intents": [{"status": "done"}, {"status": "done_empty"},
                        {"status": "failed"}],
            "facts": 3, "findings": [{"id": "f1"}],
            "held_findings": [{"id": "f2"}], "llm_calls": 4, "tool_calls": 7,
            "input_tokens": 10, "output_tokens": 5, "elapsed_seconds": 1.2345,
            "runtime": {
                "knowledge_evaluation": {
                    "sources_fetched": 2,
                    "unique_cited_fetched_sources": 1},
                "model_evaluation": {"models": {
                    "model-a": {"unsupported_claim_rate": 0.25}}},
                "abstention": {"total": 1},
            },
        }
        dims = run_dimensions(summary, store, run_id="r1")
        assert dims["task_finished"] is True
        assert dims["intents_completed"] == 2
        assert dims["facts_recorded"] == 3
        assert dims["verified_findings"] == 1
        assert dims["held_findings"] == 1
        assert dims["schema_rejections"] == 2
        assert dims["abstentions"] == 1
        assert dims["unsupported_claim_rate"] == 0.25
        assert dims["retrieval_sources_fetched"] == 2
        assert dims["retrieval_cited_sources"] == 1
        assert dims["duplicate_actions_suppressed"] == 1
        assert dims["denied_tool_calls"] == 1
        assert dims["llm_calls"] == 4 and dims["tool_calls"] == 7
        assert dims["total_tokens"] == 15
        assert dims["elapsed_seconds"] == 1.234
    finally:
        store.close()


def test_team_attribution_schema_gates_and_abstention(tmp_path, target_server):
    planner = ScriptedProvider(responses=[
        tool_call_response("add_intent", {
            "title": "Bad priority", "instruction": "probe",
            "reason": "test invalid schema", "priority": 200}, call_id="p0"),
        tool_call_response("add_intent", {
            "title": "Honest intent", "instruction": "abstain if proof missing",
            "reason": "test abstention and claim gate"}, call_id="p1"),
        text_response("queued"),
        tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
    ], model="planner-model")
    worker = ScriptedProvider(responses=[
        tool_call_response("record_finding", {
            "title": "Claimed XSS", "severity": "high", "verified": True,
            "claimed_status": "verified", "claimed_confidence": 0.9},
            call_id="w0"),
        tool_call_response("abstain", {
            "reason": "no proof quote", "status": "unknown",
            "missing_evidence": ["quote"]}, call_id="w1"),
        tool_call_response("add_note", {
            "text": "observed root endpoint", "kind": "fact"}, call_id="w2"),
        text_response("done"),
    ], model="worker-model")
    store = EventStore(tmp_path / "lasr.db")
    config = HuntConfig(
        goal="find and verify issues", target=target_server,
        workspace=tmp_path / "ws", mode="team", workers=1,
        max_tool_calls=30, max_rounds=2)
    engine = TeamEngine(planner, worker, store, config)
    try:
        summary = engine.run()
        assert summary.status == "finished"
        assert engine.rejected_intents
        assert engine.rejected_intents[0]["reason_code"] == "invalid_schema"
        assert engine.rejected_intents[0]["error"] == "intent_schema_invalid"
        assert engine.rejected_intents[0]["errors"] == [
            "priority: must be an integer between 0 and 100"]
        rejected = _events(store, "hunt.intent_rejected")
        assert rejected[0]["reason_code"] == "invalid_schema"
        claim_events = _events(store, "hunt.claim_rejected")
        assert any(e["tool"] == "add_intent"
                   and e["model"] == "planner-model" for e in claim_events)
        assert any(e["tool"] == "record_finding"
                   and e["model"] == "worker-model" for e in claim_events)
        assert summary.findings == [] and summary.held_findings == []
        abstentions = _events(store, "hunt.abstention")
        assert len(abstentions) == 1
        assert abstentions[0]["model"] == "worker-model"
        assert abstentions[0]["intent_id"]
        assert abstentions[0]["status"] == "unknown"
        assert abstentions[0]["missing_evidence"] == ["quote"]
        runtime = summary.runtime
        assert runtime["abstention"]["total"] == 1
        assert runtime["model_evaluation"]["abstentions"] == {
            "worker-model": 1}
    finally:
        store.close()


def test_cli_evaluate_reports_db_and_case_metrics(tmp_path, monkeypatch, capsys):
    store = EventStore(tmp_path / "evaluate.db")
    store.append("knowledge.route_selected", {
        "run_id": "r1", "selected": "xss_assessment",
        "query": "reflected xss", "intent_id": "i1", "model": "m1"})
    store.append("knowledge.source_fetched", {
        "run_id": "r1", "name": "xss_assessment",
        "source_url": "https://example.test/xss.md", "sha256": "1" * 64,
        "chunks_returned": 1, "total_chunks": 2, "query": "reflected xss",
        "selected_by": "router", "intent_id": "i1", "model": "m1"})
    store.append("hunt.finding", {
        "run_id": "r1", "id": "f1", "model": "m1", "status": "confirmed",
        "verified": True, "claimed_status": "verified",
        "claimed_confidence": 0.9, "source_refs": ["xss_assessment"],
        "intent_id": "i1"})
    store.append("hunt.abstention", {
        "run_id": "r1", "intent_id": "i2", "model": "m1",
        "reason": "missing proof", "missing_evidence": ["quote"],
        "status": "insufficient_evidence"})
    store.close()

    retrieval_cases = tmp_path / "retrieval.json"
    retrieval_cases.write_text(json.dumps([
        {"query": "test reflected xss in search page", "bug_class": "xss",
         "expected": ["xss_assessment"]},
        {"query": "unrelated zzz", "bug_class": "", "expected": ["xss_assessment"]},
    ]), encoding="utf-8")
    ablation_cases = tmp_path / "ablation.json"
    ablation_cases.write_text(json.dumps([
        {"query": "test reflected xss in search page", "bug_class": "xss",
         "expected": ["xss_assessment"]},
    ]), encoding="utf-8")
    out_path = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", [
        "lasr", "evaluate", "--db", str(tmp_path / "evaluate.db"),
        "--run-id", "r1", "--retrieval-cases", str(retrieval_cases),
        "--ablation-cases", str(ablation_cases), "--k", "2",
        "--out", str(out_path)])
    cli.main()
    printed = json.loads(capsys.readouterr().out)
    assert printed == json.loads(out_path.read_text(encoding="utf-8"))
    assert printed["run_id"] == "r1"
    assert printed["knowledge_evaluation"]["sources_fetched"] == 1
    assert printed["knowledge_evaluation"]["citation_correctness"] == 1.0
    assert printed["model_evaluation"]["models"]["m1"]["claims_total"] == 1
    assert printed["abstention"]["total"] == 1
    assert printed["retrieval"]["k"] == 2
    assert printed["retrieval"]["n"] == 2
    assert printed["retrieval"]["hit_rate_at_k"] == 0.5
    assert printed["ablation"]["n"] == 1
    assert printed["ablation"]["is_llm_benchmark"] is False
    assert printed["ablation"]["expected_source_coverage_on"] == 1.0
    assert printed["ablation"]["expected_source_coverage_off"] == 0.0
    assert printed["ablation"]["quality_delta"] == 1.0
