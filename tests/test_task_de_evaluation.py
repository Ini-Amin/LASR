"""Tests for Plan tasks D and E evaluation helpers."""
from __future__ import annotations

import math

import pytest

from lasr.knowledge import SourceIndex
from lasr.knowledge_evaluation import (citation_metrics, knowledge_ablation,
                                       retrieval_metrics)
from lasr.model_evaluation import (abstention_summary, calibration_report,
                                   finding_schema_errors,
                                   intent_schema_errors)
from lasr.store import EventStore

SHA_A = "a" * 64
SHA_B = "b" * 64


def _valid_finding(**extra):
    finding = {
        "title": "Reflected XSS on search",
        "severity": "high",
        "verified": True,
        "evidence": "marker reflected unencoded",
        "verification_method": "replayed request with quote marker",
        "evidence_quote": "marker reflected unencoded",
        "evidence_sha256": SHA_A,
        "source_refs": ["xss_assessment"],
        "claimed_status": "verified",
        "claimed_confidence": 0.8,
        "caller_privilege": "user",
        "upstream_verified": True,
        "stubbed_components": [],
        "replay_request": {
            "method": "GET",
            "url": "https://example.test/search?q=x",
            "headers": {"Accept": "text/html"},
            "body": "",
            "follow_redirects": True,
        },
    }
    finding.update(extra)
    return finding


def test_finding_schema_errors_accepts_valid_and_reports_deterministically():
    valid = _valid_finding()
    assert finding_schema_errors(valid) == []
    assert finding_schema_errors(valid) == finding_schema_errors(valid)
    minimal_held = {"title": "Held claim", "severity": "info"}
    assert finding_schema_errors(minimal_held) == []
    for privilege in ("anonymous", "user", "admin", "root", "cdp", ""):
        assert finding_schema_errors(
            minimal_held | {"caller_privilege": privilege}) == []
    for stubbed in ([], ["parser"], "parser, cache"):
        assert finding_schema_errors(
            minimal_held | {"stubbed_components": stubbed}) == []
    assert finding_schema_errors("not a mapping") == [
        "finding: expected an object"]


def test_finding_schema_errors_rejects_invalid_fields():
    assert finding_schema_errors({"severity": "high"}) == [
        "title: required non-empty string"]
    assert finding_schema_errors({"title": "x"}) == [
        "severity: required non-empty string"]
    assert finding_schema_errors(
        {"title": " ", "severity": "urgent"}) == [
        "title: required non-empty string",
        "severity: must be one of info, low, medium, high, critical"]
    assert finding_schema_errors(
        {"title": "x", "severity": "high", "verified": "yes",
         "upstream_verified": 1}) == [
        "verified: must be a boolean",
        "upstream_verified: must be a boolean"]

    missing_evidence = finding_schema_errors({
        "title": "x", "severity": "high", "verified": True})
    assert missing_evidence == [
        "evidence: must be a non-empty string when verified is true",
        "verification_method: must be a non-empty string when verified is true",
        "evidence_quote: must be a non-empty string when verified is true",
        "evidence_sha256: must be a 64-character hex string when verified is true",
    ]
    bad_sha = finding_schema_errors(
        {"title": "x", "severity": "high", "evidence_sha256": "abc"})
    assert bad_sha == [
        "evidence_sha256: must be a 64-character hex string"]
    bad_sha_type = finding_schema_errors(
        {"title": "x", "severity": "high", "evidence_sha256": 123})
    assert bad_sha_type == [
        "evidence_sha256: must be a 64-character hex string"]

    assert finding_schema_errors(
        {"title": "x", "severity": "high", "source_refs": "xss"}) == [
        "source_refs: must be a list of strings"]
    assert finding_schema_errors(
        {"title": "x", "severity": "high", "source_refs": ["ok", 2]}) == [
        "source_refs[1]: must be a string"]

    for bad_conf in (-0.1, 1.1, float("nan"), float("inf"), True, "0.5"):
        errors = finding_schema_errors(
            {"title": "x", "severity": "high",
             "claimed_confidence": bad_conf})
        assert errors == [
            "claimed_confidence: must be a finite number between 0 and 1"], bad_conf
    assert finding_schema_errors(
        {"title": "x", "severity": "high", "claimed_confidence": 0}) == []
    assert finding_schema_errors(
        {"title": "x", "severity": "high", "claimed_confidence": 1.0}) == []

    assert finding_schema_errors(
        {"title": "x", "severity": "high",
         "caller_privilege": "superuser"}) == [
        "caller_privilege: must be one of anonymous, user, admin, root, cdp, or empty"]
    assert finding_schema_errors(
        {"title": "x", "severity": "high",
         "caller_privilege": 7}) == [
        "caller_privilege: must be one of anonymous, user, admin, root, cdp, or empty"]
    assert finding_schema_errors(
        {"title": "x", "severity": "high", "stubbed_components": {}}) == [
        "stubbed_components: must be a list of strings or a string"]
    assert finding_schema_errors(
        {"title": "x", "severity": "high",
         "stubbed_components": ["ok", 3]}) == [
        "stubbed_components[1]: must be a string"]

    assert finding_schema_errors(
        {"title": "x", "severity": "high",
         "replay_request": "GET /"}) == [
        "replay_request: must be an object"]
    bad_replay = finding_schema_errors({
        "title": "x", "severity": "high",
        "replay_request": {"method": "", "url": 5, "headers": [],
                           "body": 9, "follow_redirects": "yes"}})
    assert bad_replay == [
        "replay_request.method: must be a non-empty string",
        "replay_request.url: must be a non-empty string",
        "replay_request.headers: must be an object of strings",
        "replay_request.body: must be a string",
        "replay_request.follow_redirects: must be a boolean",
    ]
    assert finding_schema_errors({
        "title": "x", "severity": "high",
        "replay_request": {"method": "GET", "url": "https://example.test",
                           "headers": {"X": 1}}}) == [
        "replay_request.headers: must be an object of strings"]


def test_intent_schema_errors_accepts_valid_and_rejects_invalid():
    valid = {
        "title": "Probe XSS",
        "instruction": "Test the search parameter for reflected XSS",
        "reason": "Search reflects input",
        "priority": 50,
        "estimated_cost": 0.25,
        "depends_on": ["i1"],
    }
    assert intent_schema_errors(valid) == []
    assert intent_schema_errors(valid) == intent_schema_errors(valid)
    assert intent_schema_errors({
        "title": "t", "instruction": "i", "reason": "r"}) == []
    assert intent_schema_errors({
        "title": "t", "instruction": "i", "reason": "r",
        "depends_on": "i1", "priority": 0, "estimated_cost": 0}) == []
    assert intent_schema_errors({"title": "t"}) == [
        "instruction: required non-empty string",
        "reason: required non-empty string"]
    assert intent_schema_errors({
        "title": "", "instruction": " ", "reason": None}) == [
        "title: required non-empty string",
        "instruction: required non-empty string",
        "reason: required non-empty string"]
    for bad_priority in (-1, 101, 1.5, True, "10"):
        assert intent_schema_errors({
            "title": "t", "instruction": "i", "reason": "r",
            "priority": bad_priority}) == [
            "priority: must be an integer between 0 and 100"], bad_priority
    for bad_cost in (-0.1, float("nan"), float("inf"), True, "1"):
        assert intent_schema_errors({
            "title": "t", "instruction": "i", "reason": "r",
            "estimated_cost": bad_cost}) == [
            "estimated_cost: must be a non-negative finite number"], bad_cost
    assert intent_schema_errors({
        "title": "t", "instruction": "i", "reason": "r",
        "depends_on": ["i1", 2]}) == [
        "depends_on[1]: must be a string"]
    assert intent_schema_errors({
        "title": "t", "instruction": "i", "reason": "r",
        "depends_on": {"x": 1}}) == [
        "depends_on: must be a list of strings or a string"]
    assert intent_schema_errors(None) == ["intent: expected an object"]


def test_calibration_report_aggregates_findings_reviews_and_abstentions(tmp_path):
    store = EventStore(tmp_path / "calibration.db")
    try:
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f1", "model": "model-a",
            "status": "confirmed", "verified": True,
            "claimed_status": "verified", "claimed_confidence": 0.9,
            "source_refs": ["xss_assessment"], "intent_id": "i1"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f2", "model": "model-a",
            "status": "held", "verified": True,
            "claimed_status": "verified", "claimed_confidence": 0.8})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f3", "model": "model-a",
            "status": "held", "verified": False,
            "claimed_status": "unverified", "claimed_confidence": 0.3})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f4", "model": "model-b",
            "status": "confirmed", "verified": True,
            "claimed_status": "verified", "claimed_confidence": 1.0})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f5", "model": "model-b",
            "status": "held", "verified": False,
            "claimed_status": "unverified", "claimed_confidence": 0.5})
        store.append("hunt.finding_upgraded", {
            "run_id": "r1", "id": "dup5", "duplicate_of": "f5",
            "status": "duplicate", "model": "model-b", "verified": True,
            "claimed_status": "verified"})
        store.append("hunt.finding", {
            "run_id": "r2", "id": "other", "model": "model-a",
            "status": "confirmed", "verified": True,
            "claimed_confidence": 0.1})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f6", "model": "",
            "status": "confirmed", "verified": True})
        store.append("hunt.abstention", {
            "run_id": "r1", "intent_id": "i1", "model": "model-a",
            "reason": "no evidence", "missing_evidence": ["quote"],
            "status": "insufficient_evidence"})
        store.append("hunt.abstention", {
            "run_id": "r1", "intent_id": "i2", "model": "model-a",
            "reason": "unknown", "missing_evidence": [],
            "status": "unknown"})
        store.append("hunt.abstention", {
            "run_id": "r2", "intent_id": "i9", "model": "model-b",
            "reason": "other run", "missing_evidence": [],
            "status": "unknown"})
        store.append("finding.reviewed", {
            "run_id": "r1", "finding_id": "f1", "verdict": "uphold",
            "confidence": 0.9, "reviewer_model": "reviewer-a"})
        store.append("finding.reviewed", {
            "run_id": "r1", "finding_id": "f2",
            "verdict": "downgrade_held", "confidence": 0.4,
            "reviewer_model": "reviewer-a"})
        store.append("finding.reviewed", {
            "run_id": "r1", "finding_id": "f3", "verdict": "reject",
            "confidence": 0.7, "reviewer_model": "reviewer-a"})
        store.append("finding.reviewed", {
            "run_id": "r1", "finding_id": "f4",
            "verdict": "downgrade_held", "confidence": 1.0,
            "reviewer_model": "deterministic"})
        store.append("finding.reviewed", {
            "run_id": "r2", "finding_id": "other", "verdict": "uphold",
            "confidence": 0.2, "reviewer_model": "reviewer-a"})

        report = calibration_report(store, run_id="r1")
        assert report["run_id"] == "r1"
        assert sorted(report["models"]) == ["model-a", "model-b", "unknown"]
        assert report["total_abstentions"] == 2
        assert report["abstentions"] == {"model-a": 2}

        model_a = report["models"]["model-a"]
        assert model_a["claims_total"] == 3
        assert model_a["claimed_verified"] == 2
        assert model_a["confirmed_findings"] == 1
        assert model_a["held_findings"] == 2
        assert model_a["verified_precision"] == 0.5
        assert model_a["mean_claimed_confidence"] == 0.6667
        assert model_a["actual_verified_rate"] == 0.3333
        assert model_a["confidence_gap"] == 0.3334
        assert model_a["unsupported_claim_rate"] == 0.5
        buckets = model_a["calibration_by_bucket"]
        assert list(buckets) == [
            "0.0-0.2", "0.2-0.4", "0.4-0.6", "0.6-0.8", "0.8-1.0"]
        assert buckets["0.8-1.0"] == {
            "claimed": 2, "claimed_count": 2,
            "confirmed": 1, "confirmed_count": 1,
            "verified_rate": 0.5}
        assert buckets["0.2-0.4"]["claimed"] == 1
        assert buckets["0.2-0.4"]["verified_rate"] == 0.0
        assert buckets["0.0-0.2"]["claimed"] == 0

        model_b = report["models"]["model-b"]
        assert model_b["claims_total"] == 2
        assert model_b["claimed_verified"] == 2
        # f4 was downgraded by the reviewer, so it is no longer confirmed.
        assert model_b["confirmed_findings"] == 1
        assert model_b["held_findings"] == 1
        assert model_b["verified_precision"] == 0.5
        assert model_b["mean_claimed_confidence"] == 0.75
        assert model_b["actual_verified_rate"] == 0.5
        assert model_b["confidence_gap"] == 0.25
        assert model_b["unsupported_claim_rate"] == 0.5
        assert model_b["calibration_by_bucket"]["0.8-1.0"]["claimed"] == 1
        assert model_b["calibration_by_bucket"]["0.8-1.0"]["verified_rate"] == 0.0
        assert model_b["calibration_by_bucket"]["0.4-0.6"]["claimed"] == 1
        assert model_b["calibration_by_bucket"]["0.4-0.6"]["verified_rate"] == 1.0

        unknown = report["models"]["unknown"]
        assert unknown["claims_total"] == 1
        assert unknown["confirmed_findings"] == 1
        assert unknown["mean_claimed_confidence"] == 0.0
        assert unknown["actual_verified_rate"] == 1.0
        assert unknown["confidence_gap"] == -1.0

        reviewers = report["reviewer_calibration"]
        assert reviewers["reviewer-a"]["reviewed_total"] == 3
        assert reviewers["reviewer-a"]["uphold"] == 1
        assert reviewers["reviewer-a"]["downgrade_held"] == 1
        assert reviewers["reviewer-a"]["reject"] == 1
        assert reviewers["reviewer-a"]["mean_confidence_uphold"] == 0.9
        assert reviewers["reviewer-a"]["mean_confidence_downgrade_held"] == 0.4
        assert reviewers["deterministic"]["downgrade_held"] == 1
        assert reviewers["deterministic"]["mean_confidence_downgrade_held"] == 1.0
        assert reviewers["deterministic"]["mean_confidence_uphold"] == 0.0

        all_runs = calibration_report(store)
        assert all_runs["models"]["model-a"]["claims_total"] == 4
        assert all_runs["total_abstentions"] == 3
        assert all_runs["reviewer_calibration"]["reviewer-a"]["reviewed_total"] == 4
    finally:
        store.close()


def test_calibration_report_empty_store(tmp_path):
    store = EventStore(tmp_path / "empty.db")
    try:
        report = calibration_report(store)
        assert report == {
            "run_id": "",
            "models": {},
            "abstentions": {},
            "total_abstentions": 0,
            "reviewer_calibration": {},
        }
    finally:
        store.close()


def test_abstention_summary_groups_and_preserves_entries(tmp_path):
    store = EventStore(tmp_path / "abstain.db")
    try:
        store.append("hunt.abstention", {
            "run_id": "r1", "intent_id": "i1", "model": "m1",
            "reason": "missing proof", "missing_evidence": ["quote", "blob"],
            "status": "insufficient_evidence"})
        store.append("hunt.abstention", {
            "run_id": "r1", "intent_id": "i2", "model": "m2",
            "reason": "unknown", "missing_evidence": "quote",
            "status": "unknown"})
        store.append("hunt.abstention", {
            "run_id": "r2", "intent_id": "i9", "model": "m1",
            "reason": "other", "missing_evidence": [],
            "status": "unknown"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f1", "model": "m1",
            "status": "held", "verified": False})
        summary = abstention_summary(store, run_id="r1")
        assert summary["total"] == 2
        assert summary["by_model"] == {"m1": 1, "m2": 1}
        assert summary["by_status"] == {
            "insufficient_evidence": 1, "unknown": 1}
        assert summary["by_intent"] == {"i1": 1, "i2": 1}
        assert summary["entries"] == [
            {"run_id": "r1", "intent_id": "i1", "model": "m1",
             "reason": "missing proof",
             "missing_evidence": ["quote", "blob"],
             "status": "insufficient_evidence"},
            {"run_id": "r1", "intent_id": "i2", "model": "m2",
             "reason": "unknown", "missing_evidence": ["quote"],
             "status": "unknown"},
        ]
        all_summary = abstention_summary(store)
        assert all_summary["total"] == 3
        assert all_summary["by_model"] == {"m1": 2, "m2": 1}
        empty = abstention_summary(store, run_id="nope")
        assert empty == {"total": 0, "by_model": {}, "by_status": {},
                         "by_intent": {}, "entries": []}
    finally:
        store.close()


def test_retrieval_metrics_uses_curated_index_and_ranks_top_k():
    index = SourceIndex.load_curated()
    cases = [
        {"query": "test reflected xss in search page",
         "bug_class": "xss", "expected": ["xss_assessment"]},
        {"query": "path traversal read local files",
         "bug_class": "lfi", "expected": ["file_access_flow"]},
        {"query": "qwertyzzz asdfgh",
         "bug_class": "", "expected": ["xss_assessment"]},
    ]
    metrics = retrieval_metrics(index, cases, k=3)
    assert metrics["k"] == 3
    assert metrics["n"] == 3
    rows = metrics["rows"]
    assert rows[0]["selected"] == "xss_assessment"
    assert rows[0]["hit"] is True
    assert rows[0]["reciprocal_rank"] == 1.0
    assert rows[0]["precision"] > 0
    assert rows[0]["ranked"][0] == "xss_assessment"
    assert len(rows[0]["ranked"]) <= 3
    assert rows[1]["selected"] == "file_access_flow"
    assert rows[1]["hit"] is True
    assert rows[2]["selected"] == ""
    assert rows[2]["ranked"] == []
    assert rows[2]["hit"] is False
    assert rows[2]["precision"] == 0.0
    assert rows[2]["reciprocal_rank"] == 0.0
    assert metrics["hit_rate_at_k"] == 0.6667
    assert metrics["mrr"] == 0.6667
    assert metrics["precision_at_k"] == round(
        sum(row["precision"] for row in rows) / 3, 4)
    again = retrieval_metrics(index, cases, k=3)
    assert again == metrics

    top1 = retrieval_metrics(index, cases, k=1)
    assert len(top1["rows"][0]["ranked"]) == 1
    assert top1["rows"][0]["precision"] == 1.0
    assert retrieval_metrics(index, [], k=2) == {
        "k": 2, "n": 0, "hit_rate_at_k": 0.0, "precision_at_k": 0.0,
        "mrr": 0.0, "rows": []}
    with pytest.raises(ValueError):
        retrieval_metrics(index, cases, k=0)


def test_citation_metrics_counts_coverage_correctness_and_query_hits(tmp_path):
    store = EventStore(tmp_path / "citations.db")
    try:
        store.append("knowledge.route_selected", {
            "run_id": "r1", "selected": "xss_assessment",
            "query": "reflected xss", "intent_id": "i1",
            "role": "worker", "worker_id": "w1"})
        store.append("knowledge.route_selected", {
            "run_id": "r1", "selected": "ssrf_flow",
            "query": "ssrf metadata", "intent_id": "i2",
            "role": "worker", "worker_id": "w1"})
        store.append("knowledge.source_fetched", {
            "run_id": "r1", "name": "xss_assessment",
            "source_url": "https://example.test/xss.md",
            "sha256": "1" * 64, "chunks_returned": 2,
            "total_chunks": 5, "query": "reflected xss",
            "selected_by": "router", "intent_id": "i1"})
        store.append("knowledge.source_fetched", {
            "run_id": "r1", "name": "ssrf_flow",
            "source_url": "https://example.test/ssrf.md",
            "sha256": "2" * 64, "chunks_returned": 3,
            "total_chunks": 6, "query": "ssrf metadata",
            "selected_by": "router", "intent_id": "i2"})
        store.append("knowledge.source_fetched", {
            "run_id": "r1", "name": "sql_injection_flow",
            "source_url": "https://example.test/sqli.md",
            "sha256": "3" * 64, "chunks_returned": 1,
            "total_chunks": 4, "query": "union select",
            "selected_by": "explicit", "intent_id": "i3"})
        store.append("knowledge.hash_mismatch", {
            "run_id": "r1", "name": "unused"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f1", "model": "m1",
            "status": "confirmed", "verified": True,
            "source_refs": ["xss_assessment"], "intent_id": "i1"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f2", "model": "m1",
            "status": "confirmed", "verified": True,
            "source_refs": ["https://example.test/ssrf.md"],
            "intent_id": "i2"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f3", "model": "m2",
            "status": "held", "verified": True,
            "source_refs": ["xss_assessment", "bogus_source"],
            "intent_id": "i1"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f4", "model": "m2",
            "status": "held", "verified": False,
            "source_refs": [], "intent_id": "i1"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f5", "model": "m2",
            "status": "held", "verified": False,
            "source_refs": ["ssrf_flow"], "intent_id": "i2"})
        store.append("hunt.finding_upgraded", {
            "run_id": "r1", "id": "dup5", "duplicate_of": "f5",
            "status": "duplicate", "verified": True,
            "source_refs": ["ssrf_flow"], "intent_id": "i2"})
        store.append("knowledge.source_fetched", {
            "run_id": "r2", "name": "other_source",
            "source_url": "https://example.test/other.md",
            "sha256": "4" * 64, "chunks_returned": 9,
            "total_chunks": 9, "query": "x", "selected_by": "router"})
        store.append("hunt.finding", {
            "run_id": "r2", "id": "f6", "model": "m1",
            "status": "confirmed", "verified": True,
            "source_refs": ["other_source"], "intent_id": "i9"})

        metrics = citation_metrics(store, run_id="r1")
        assert metrics["routes_selected"] == 2
        assert metrics["sources_fetched"] == 3
        assert metrics["chunks_returned"] == 6
        assert metrics["findings_total"] == 5
        assert metrics["findings_with_source_refs"] == 4
        assert metrics["citation_coverage"] == 0.8
        assert metrics["cited_refs_total"] == 5
        assert metrics["cited_refs_resolved_to_fetched"] == 4
        assert metrics["citation_correctness"] == 0.8
        assert metrics["knowledge_utilization_rate"] == 0.6667
        assert metrics["unsupported_claim_rate"] == 0.25
        assert metrics["routed_queries_evaluated"] == 2
        assert metrics["hit_rate_at_k"] == 1.0
        assert metrics["precision_at_k"] == 1.0
        assert metrics["unique_fetched_sources"] == 3
        assert metrics["unique_cited_fetched_sources"] == 2
        again = citation_metrics(store, run_id="r1")
        assert again == metrics

        all_metrics = citation_metrics(store)
        assert all_metrics["sources_fetched"] == 4
        assert all_metrics["findings_total"] == 6
        assert all_metrics["chunks_returned"] == 15
    finally:
        store.close()


def test_citation_metrics_falls_back_to_router_fetch_and_empty_store(tmp_path):
    store = EventStore(tmp_path / "router_fallback.db")
    try:
        empty = citation_metrics(store)
        assert empty == {
            "routes_selected": 0, "sources_fetched": 0,
            "chunks_returned": 0, "findings_total": 0,
            "findings_with_source_refs": 0, "citation_coverage": 0.0,
            "cited_refs_total": 0, "cited_refs_resolved_to_fetched": 0,
            "citation_correctness": 0.0,
            "knowledge_utilization_rate": 0.0,
            "unsupported_claim_rate": 0.0,
            "hit_rate_at_k": 0.0, "precision_at_k": 0.0,
            "routed_queries_evaluated": 0,
            "unique_fetched_sources": 0,
            "unique_cited_fetched_sources": 0,
        }
        store.append("knowledge.source_fetched", {
            "run_id": "r3", "name": "xss_assessment",
            "source_url": "https://example.test/xss.md",
            "sha256": "5" * 64, "chunks_returned": 1,
            "total_chunks": 2, "query": "reflected xss",
            "selected_by": "router", "intent_id": "i1"})
        store.append("hunt.finding", {
            "run_id": "r3", "id": "f1", "model": "m1",
            "status": "confirmed", "verified": True,
            "source_refs": ["xss_assessment"], "intent_id": "i1"})
        metrics = citation_metrics(store, run_id="r3")
        assert metrics["routes_selected"] == 0
        assert metrics["routed_queries_evaluated"] == 1
        assert metrics["hit_rate_at_k"] == 1.0
        assert metrics["precision_at_k"] == 1.0
    finally:
        store.close()


def test_citation_correctness_requires_fetched_not_just_routed_source(tmp_path):
    from lasr.knowledge_evaluation import citation_metrics
    store = EventStore(tmp_path / "citation-route.db")
    try:
        store.append("knowledge.route_selected", {
            "run_id": "r1", "selected": "surface_mapping",
            "query": "map the target surface", "intent_id": "i1"})
        store.append("hunt.finding", {
            "run_id": "r1", "id": "f1", "status": "held",
            "verified": False, "intent_id": "i1",
            "source_refs": ["surface_mapping"]})
        metrics = citation_metrics(store, run_id="r1")
        assert metrics["routes_selected"] == 1
        assert metrics["sources_fetched"] == 0
        assert metrics["findings_with_source_refs"] == 1
        assert metrics["citation_coverage"] == 1.0
        assert metrics["cited_refs_total"] == 1
        assert metrics["cited_refs_resolved_to_fetched"] == 0
        assert metrics["citation_correctness"] == 0.0
        assert metrics["knowledge_utilization_rate"] == 0.0
        assert metrics["unique_fetched_sources"] == 0
        assert metrics["unique_cited_fetched_sources"] == 0
    finally:
        store.close()


def test_knowledge_ablation_is_offline_retrieval_only(tmp_path):
    index = SourceIndex.load_curated()
    cases = [
        {"query": "test reflected xss in search page",
         "bug_class": "xss", "expected": ["xss_assessment"]},
        {"query": "path traversal read local files",
         "bug_class": "lfi", "expected": ["file_access_flow"],
         "baseline_answer_tokens": 100},
        {"query": "qwertyzzz asdfgh",
         "bug_class": "", "expected": ["xss_assessment"],
         "baseline_context": "no source named here"},
        {"query": "check ssrf to cloud metadata",
         "bug_class": "ssrf", "expected": ["ssrf_flow"],
         "baseline_context": "Baseline mentions ssrf_flow already"},
    ]
    report = knowledge_ablation(cases, index=index)
    assert report["n"] == 4
    assert report["kind"] == "offline_retrieval_ablation"
    assert report["is_llm_benchmark"] is False
    assert "not an LLM" in report["honesty_note"]
    rows = report["rows"]
    assert rows[0]["selected"] == "xss_assessment"
    assert rows[0]["expected_source_coverage_on"] == 1.0
    assert rows[0]["expected_source_coverage_off"] == 0.0
    assert rows[0]["quality_delta"] == 1.0
    assert "Source: xss_assessment" in rows[0]["context_on"]
    assert rows[0]["context_chars_on"] == len(rows[0]["context_on"])
    assert rows[0]["token_estimate_on"] == math.ceil(
        len(rows[0]["context_on"]) / 4)
    assert rows[0]["context_chars_off"] == 0
    assert rows[0]["token_estimate_off"] == 0

    assert rows[1]["selected"] == "file_access_flow"
    assert rows[1]["baseline_answer_tokens"] == 100
    assert rows[1]["total_token_estimate_on"] == (
        100 + rows[1]["token_estimate_on"])
    assert rows[1]["total_token_estimate_off"] == 100

    assert rows[2]["selected"] == ""
    assert rows[2]["expected_source_coverage_on"] == 0.0
    assert rows[2]["context_on"] == ""
    assert rows[2]["context_chars_on"] == 0

    assert rows[3]["expected_source_coverage_on"] == 1.0
    assert rows[3]["expected_source_coverage_off"] == 1.0
    assert rows[3]["quality_delta"] == 0.0
    assert rows[3]["context_chars_off"] == len(
        "Baseline mentions ssrf_flow already")

    assert report["expected_source_coverage_on"] == 0.75
    assert report["expected_source_coverage_off"] == 0.25
    assert report["quality_delta"] == 0.5
    assert report["context_chars_on"] == sum(
        row["context_chars_on"] for row in rows)
    assert report["token_estimate_on"] == sum(
        row["token_estimate_on"] for row in rows)
    assert report["context_chars_off"] == sum(
        row["context_chars_off"] for row in rows)
    assert report["token_estimate_off"] == sum(
        row["token_estimate_off"] for row in rows)
    assert knowledge_ablation(cases, index=index) == report
    # Default index loads the curated manifest when omitted.
    default_report = knowledge_ablation(cases)
    assert default_report == report

    empty = knowledge_ablation([], index=index)
    assert empty["n"] == 0
    assert empty["rows"] == []
    assert empty["expected_source_coverage_on"] == 0.0
    assert empty["quality_delta"] == 0.0
    assert empty["context_chars_on"] == 0
    with pytest.raises(ValueError):
        knowledge_ablation(["not a mapping"], index=index)
