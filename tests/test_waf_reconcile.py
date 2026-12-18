"""Hermetic tests for conflict-preserving WAF log reconciliation verdicts."""
from __future__ import annotations

import pytest

from lasr.waf_reconcile import reconcile_waf_evidence

RUN = {
    "origin": "https://target.example",
    "source": "10.0.0.5",
    "expected_user_agent": "ScannerUA/1.0",
    "start_utc": "2026-12-18T10:00:00Z",
    "end_utc": "2026-12-18T11:00:00Z",
    "requests": [
        {"request_id": "req-1", "activity": "GET /search?q=probe"},
    ],
}


def _event(**overrides):
    base = {
        "request_id": "req-1",
        "source": "10.0.0.5",
        "origin": "https://target.example",
        "time": "2026-12-18T10:15:00Z",
        "activity": "GET /search?q=probe",
        "user_agent": "ScannerUA/1.0",
        "action": "blocked",
    }
    base.update(overrides)
    return base


def test_unique_matching_event_is_corroborated():
    report = reconcile_waf_evidence(RUN, [_event()])
    assert report["counts"]["corroborated"] == 1
    assert report["events"][0]["verdict"] == "corroborated"
    assert report["unresolved_requests"] == []


def test_user_agent_only_match_is_candidate_not_corroborated():
    report = reconcile_waf_evidence(RUN, [_event(request_id="req-other")])
    verdicts = [item["verdict"] for item in report["events"]]
    assert verdicts == ["candidate"]
    assert report["counts"]["candidate"] == 1
    assert report["unresolved_requests"][0]["request_id"] == "req-1"


def test_duplicate_request_ids_are_unresolved_not_corroborated():
    report = reconcile_waf_evidence(RUN, [_event(), _event()])
    assert [item["verdict"] for item in report["events"]] == [
        "unresolved", "unresolved"]
    assert {item["reason"] for item in report["events"]} == {"duplicate_id"}
    assert report["unresolved_requests"][0]["reason"] == "duplicate_id"


def test_outside_source_origin_window_and_conflict_verdicts():
    report = reconcile_waf_evidence(RUN, [
        _event(request_id="req-1", source="198.51.100.9"),
        _event(request_id="req-2", origin="https://other.example"),
        _event(request_id="req-3", time="2026-12-18T12:00:00Z"),
        _event(request_id="req-1", activity="POST /search"),
    ])
    by_reason = {item["reason"]: item for item in report["events"]}
    assert by_reason["other_source"]["verdict"] == "outside"
    assert by_reason["outside_scope_or_time"]["verdict"] == "outside"
    # The other-source row does not count toward the matching-source
    # duplicate counter; the in-source row surfaces its activity conflict.
    assert by_reason["conflicting_activity"]["verdict"] == "unresolved"
    assert report["counts"]["outside"] == 3
    assert report["counts"]["unresolved"] == 1


def test_activity_mismatch_and_missing_log_row_are_unresolved():
    report = reconcile_waf_evidence(RUN, [_event(activity="POST /search")])
    assert report["events"][0]["verdict"] == "unresolved"
    assert report["events"][0]["reason"] == "conflicting_activity"
    assert report["unresolved_requests"][0]["reason"] == "conflicting_activity"

    empty = reconcile_waf_evidence(RUN, [])
    assert empty["unresolved_requests"][0]["reason"] == "missing_log_row"
    assert empty["counts"] == {
        "corroborated": 0, "candidate": 0, "outside": 0,
        "unmatched": 0, "unresolved": 0}


def test_missing_source_or_incomplete_event_stays_unresolved():
    report = reconcile_waf_evidence(RUN, [
        _event(source=""),
        _event(request_id="req-9", action=None),
        _event(request_id="req-10", user_agent="OtherUA/9"),
    ])
    reasons = [item["reason"] for item in report["events"]]
    assert "missing_source" in reasons
    assert "incomplete_event" in reasons
    assert "no_independent_match" in reasons
    assert report["counts"]["unresolved"] == 2
    assert report["counts"]["unmatched"] == 1


def test_run_validation_rejects_ambiguous_origin_and_bad_window():
    with pytest.raises(ValueError):
        reconcile_waf_evidence({**RUN, "origin": "https://target.example/path"},
                               [])
    with pytest.raises(ValueError):
        reconcile_waf_evidence({**RUN, "start_utc": "not-a-time"}, [])
    with pytest.raises(ValueError):
        reconcile_waf_evidence({**RUN, "end_utc": RUN["start_utc"]}, [])
    with pytest.raises(ValueError):
        reconcile_waf_evidence({**RUN, "requests": []}, [])
