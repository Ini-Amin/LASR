"""Tests for the offline Sec-ACE adapter surface export and summaries."""
from __future__ import annotations

import hashlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr import cli
from lasr.defensive_results import (
    DefensiveCaseResult, parse_defensive_results, summarize_defensive_payload)
from lasr.knowledge import SourceEntry, SourceIndex
from lasr.sec_ace_adapter import (
    HONEST_RESULT_LABELS, SecAceAdapterSurface, adapter_surface_manifest,
    retrieval_utilization_summary)
from lasr.store import EventStore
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


def test_adapter_surface_manifest_exposes_retrieval_and_honesty_flags():
    manifest = adapter_surface_manifest(codemode=True)
    assert manifest["schema_version"] == 1
    assert manifest["codemode"] is True
    assert manifest["retrieval_tool"]["function"]["name"] == "knowledge_retrieve"
    assert manifest["official_harness_vendored"] is False
    assert manifest["official_score_claimed"] is False
    assert set(manifest["honest_result_labels"]) == set(HONEST_RESULT_LABELS)
    assert "knowledge_retrieve" in manifest["worker_tool_names"]
    assert manifest["worker_tool_names"].count("knowledge_retrieve") == 1
    assert manifest["note"]

    plain = adapter_surface_manifest(codemode=False)
    assert plain["codemode"] is False
    assert plain["worker_tool_names"].count("knowledge_retrieve") == 1


def test_retrieval_utilization_summary_counts_labels_and_citations(tmp_path):
    store = EventStore(tmp_path / "traces.db")
    try:
        store.append("knowledge.retrieval_result", {
            "run_id": "r1", "label": "source_chunks_hash_verified",
            "retrieved": True, "selected": "xss_assessment"})
        store.append("knowledge.retrieval_result", {
            "run_id": "r1", "label": "manifest_metadata_only",
            "retrieved": False, "selected": "xss_assessment"})
        store.append("knowledge.retrieval_result", {
            "run_id": "r1", "label": "retrieval_failed_no_chunks_verified",
            "retrieved": False, "selected": "xss_assessment"})
        store.append("knowledge.retrieval_result", {
            "run_id": "r2", "label": "source_chunks_hash_verified",
            "retrieved": True, "selected": "xss_assessment"})
        store.append("knowledge.source_fetched", {
            "run_id": "r1", "name": "xss_assessment",
            "chunks_returned": 1, "sha256": "1" * 64})
        store.append("knowledge.source_fetched", {
            "run_id": "r1", "name": "other_source",
            "chunks_returned": 1, "sha256": "2" * 64})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f1", "status": "confirmed",
            "verified": True, "source_refs": ["xss_assessment"],
            "intent_id": "i1"})

        summary = retrieval_utilization_summary(store, run_id="r1")
        assert summary["run_id"] == "r1"
        assert summary["retrieval_calls"] == 3
        assert summary["result_labels"] == {
            "source_chunks_hash_verified": 1,
            "manifest_metadata_only": 1,
            "retrieval_failed_no_chunks_verified": 1,
        }
        assert summary["hash_verified_retrievals"] == 1
        assert summary["failed_retrievals"] == 1
        assert summary["metadata_only_retrievals"] == 1
        assert summary["sources_fetched"] == 2
        assert summary["unique_fetched_sources"] == 2
        assert summary["unique_cited_fetched_sources"] == 1
        assert summary["knowledge_utilization_rate"] == 0.5
        assert summary["utilization_measurable"] is True
        assert summary["citation_metrics"]["citation_correctness"] == 1.0

        all_runs = retrieval_utilization_summary(store)
        assert all_runs["retrieval_calls"] == 4
        assert all_runs["hash_verified_retrievals"] == 2
    finally:
        store.close()


def test_retrieval_utilization_summary_is_explicit_when_unmeasurable(tmp_path):
    store = EventStore(tmp_path / "empty.db")
    try:
        summary = retrieval_utilization_summary(store)
        assert summary["retrieval_calls"] == 0
        assert summary["result_labels"] == {}
        assert summary["sources_fetched"] == 0
        assert summary["knowledge_utilization_rate"] == 0.0
        assert summary["utilization_measurable"] is False
    finally:
        store.close()


def test_defensive_payload_round_trip_and_validation():
    payload = {
        "family": "GHSA",
        "planned": ["a", "b", "c"],
        "results": [
            {"case_id": "a", "outcome": "passed", "input_tokens": 100,
             "output_tokens": 20, "cached_input_tokens": 10},
            {"case_id": "b", "outcome": "failed"},
            {"case_id": "c", "outcome": "error"},
        ],
    }
    family, planned, results = parse_defensive_results(payload)
    assert family == "GHSA"
    assert planned == ("a", "b", "c")
    assert results[0] == DefensiveCaseResult(
        "a", "passed", 100, 20, 10)

    summary = summarize_defensive_payload(payload)
    assert summary["family"] == "GHSA"
    assert summary["planned"] == 3
    assert summary["reported"] == 3
    assert summary["passed"] == 1
    assert summary["failed"] == 1
    assert summary["errors"] == 1
    assert summary["missing"] == 0
    assert summary["pass_rate_all"] == pytest.approx(1 / 3)
    assert summary["input_tokens_reported"] == 100
    assert summary["cached_reported_cases"] == 1

    missing = summarize_defensive_payload(
        {"family": "Defense", "planned": ["a", "b"], "results": []})
    assert missing["missing"] == 2
    assert missing["pass_rate_reported"] is None

    with pytest.raises(ValueError):
        parse_defensive_results(
            {"family": "CTF", "planned": ["a"], "results": []})
    with pytest.raises(ValueError):
        parse_defensive_results(
            {"family": "GHSA", "planned": ["a"], "results": "not-a-list"})
    with pytest.raises(ValueError):
        parse_defensive_results({
            "family": "GHSA", "planned": ["a"],
            "results": [{"case_id": "a", "outcome": "passed",
                         "unexpected": 1}]})
    with pytest.raises(TypeError):
        parse_defensive_results(["not", "a", "mapping"])


def test_cli_sec_ace_surface_exports_schema(tmp_path, monkeypatch, capsys):
    out_path = tmp_path / "surface.json"
    monkeypatch.setattr(sys, "argv", [
        "lasr", "sec-ace", "surface", "--codemode", "--out", str(out_path)])
    cli.main()
    printed = json.loads(capsys.readouterr().out)
    assert printed == json.loads(out_path.read_text(encoding="utf-8"))
    assert printed["retrieval_tool"]["function"]["name"] == "knowledge_retrieve"
    assert printed["codemode"] is True
    assert printed["official_harness_vendored"] is False
    assert printed["official_score_claimed"] is False
    assert "source_chunks_hash_verified" in printed["honest_result_labels"]


def test_cli_sec_ace_report_combines_trace_and_defensive_metrics(
        tmp_path, monkeypatch, capsys):
    store = EventStore(tmp_path / "report.db")
    store.append("knowledge.retrieval_result", {
        "run_id": "r1", "label": "source_chunks_hash_verified",
        "retrieved": True, "selected": "xss_assessment"})
    store.append("knowledge.source_fetched", {
        "run_id": "r1", "name": "xss_assessment",
        "chunks_returned": 1, "sha256": "1" * 64})
    store.append("hunt.finding", {
        "run_id": "r1", "id": "f1", "status": "confirmed",
        "verified": True, "source_refs": ["xss_assessment"]})
    store.close()

    defensive_file = tmp_path / "defensive.json"
    defensive_file.write_text(json.dumps({
        "family": "Defense",
        "planned": ["t1", "t2"],
        "results": [{"case_id": "t1", "outcome": "passed"}],
    }), encoding="utf-8")
    out_path = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", [
        "lasr", "sec-ace", "report", "--db", str(tmp_path / "report.db"),
        "--run-id", "r1", "--defensive-results", str(defensive_file),
        "--out", str(out_path)])
    cli.main()
    printed = json.loads(capsys.readouterr().out)
    assert printed == json.loads(out_path.read_text(encoding="utf-8"))
    assert printed["official_harness_vendored"] is False
    assert printed["official_score_claimed"] is False
    utilization = printed["retrieval_utilization"]
    assert utilization["run_id"] == "r1"
    assert utilization["retrieval_calls"] == 1
    assert utilization["result_labels"] == {
        "source_chunks_hash_verified": 1}
    assert utilization["knowledge_utilization_rate"] == 1.0
    assert utilization["utilization_measurable"] is True
    defensive = printed["defensive_summary"]
    assert defensive["family"] == "Defense"
    assert defensive["missing"] == 1
    assert defensive["pass_rate_all"] == 0.5


def test_cli_sec_ace_report_requires_inputs_and_rejects_bad_results(
        tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lasr", "sec-ace", "report"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert "pass --db and/or --defensive-results" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({
        "family": "GHSA", "planned": ["a"],
        "results": [{"case_id": "other", "outcome": "passed"}]}),
        encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "lasr", "sec-ace", "report", "--defensive-results", str(bad)])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2
    assert "unknown or duplicate result case ID" in capsys.readouterr().err


def test_sec_ace_e2e_retrieve_trace_flows_into_cli_report(
        tmp_path, monkeypatch, capsys):
    files = {
        "/xss.md": (
            b"# Cross-site scripting\n\n"
            b"Reflect a harmless marker in HTML and script contexts to test XSS.\n"
        ),
    }
    lab = _SourceLab(files)
    try:
        sha = hashlib.sha256(files["/xss.md"]).hexdigest()
        index = SourceIndex.from_entries([SourceEntry(
            name="xss_assessment", bug_class="xss",
            use="Test reflected cross-site scripting in HTML contexts",
            when_used="input is reflected in an HTML page",
            source_url=lab.base + "/xss.md", sha256=sha,
            attribution="Example XSS reference")])
        db_path = tmp_path / "e2e.db"
        store = EventStore(db_path)
        tools = ToolExecutor(
            store=store, run_id="e2e", workspace=tmp_path / "ws",
            scope=HuntScope.build(lab.base), approval_mode="allow",
            source_index=index)
        result = SecAceAdapterSurface(tools).handle(
            "knowledge_retrieve",
            {"query": "reflected xss in html page", "bug_class": "xss"},
            {"role": "worker", "intent_id": "i1", "model": "model-a"})
        assert result["label"] == "source_chunks_hash_verified"
        store.append("hunt.finding", {
            "run_id": "e2e", "id": "f1", "status": "confirmed",
            "verified": True, "source_refs": ["xss_assessment"]})
        store.close()
    finally:
        lab.close()

    defensive_file = tmp_path / "defensive.json"
    defensive_file.write_text(json.dumps({
        "family": "GHSA", "planned": ["case-1"],
        "results": [{"case_id": "case-1", "outcome": "passed",
                     "input_tokens": 12, "output_tokens": 3}]}),
        encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "lasr", "sec-ace", "report", "--db", str(db_path),
        "--run-id", "e2e", "--defensive-results", str(defensive_file)])
    cli.main()
    report = json.loads(capsys.readouterr().out)
    utilization = report["retrieval_utilization"]
    assert utilization["retrieval_calls"] == 1
    assert utilization["result_labels"] == {
        "source_chunks_hash_verified": 1}
    assert utilization["sources_fetched"] == 1
    assert utilization["knowledge_utilization_rate"] == 1.0
    assert utilization["utilization_measurable"] is True
    assert report["defensive_summary"]["passed"] == 1
    assert report["defensive_summary"]["input_tokens_reported"] == 12
    assert report["official_harness_vendored"] is False
    assert report["official_score_claimed"] is False
