from __future__ import annotations

import hashlib
import json
import urllib.parse
import uuid
from pathlib import Path

import pytest

from lasr.harness import HarnessAdapter
from lasr.store import EventStore
from scripts import owasp_repro
from scripts.owasp_repro import evaluate, fixture_usernames, local_base_url


POSITIVE_BODY = "Your results are:\nUser01 \nUser02 \nUser03 \nfoo \n"
EMPTY_BODY = "Your results are:\n"


def _response(url: str, status: int, body: str) -> dict[str, object]:
    return {
        "method": "GET",
        "final_method": "GET",
        "request_url": url,
        "final_url": url,
        "request_headers": {},
        "status": status,
        "response_headers": {"Content-Type": "text/html;charset=UTF-8"},
        "content_type": "text/html;charset=UTF-8",
        "body": body,
        "body_base64": None,
        "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "body_byte_length": len(body.encode()),
        "truncated": False,
        "redirect_chain": [],
        "retries_used": 0,
        "proxy_used": False,
        "auth_fingerprints": {},
        "elapsed_ms": 1,
    }


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, responder, attempts: int = 1):
    calls: list[dict[str, object]] = []

    def transport(**kwargs):
        calls.append(dict(kwargs))
        return responder(kwargs["url"])

    monkeypatch.setattr("lasr.harness.perform_observation", transport)
    ca = tmp_path / "ca.pem"
    ca.write_bytes(b"scoped test CA fixture\n")
    store = EventStore(tmp_path / "events.db")
    adapter = HarnessAdapter(store)
    try:
        report = evaluate(
            adapter,
            store,
            run_id=f"owasp-test-{uuid.uuid4().hex}",
            base_url="https://localhost:18443/benchmark",
            origin="https://localhost:18443",
            tls_ca_file=ca,
            payload="' OR '1'='1",
            readiness_attempts=attempts,
            readiness_delay=0,
            timeout=3,
            identity={"image_id": "sha256:" + "a" * 64, "manifest_verified": True},
            identity_errors=[],
            sleep=lambda _: None,
            cases=(owasp_repro.CASES[0], owasp_repro.CASES[-1]),
        )
        return report, calls, store
    except Exception:
        store.close()
        raise


def _normal_response(url: str) -> dict[str, object]:
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    if query.get("BenchmarkTest00026") == ["' OR '1'='1"]:
        return _response(url, 200, POSITIVE_BODY)
    return _response(url, 200, EMPTY_BODY)


def test_real_adapter_claim_tls_and_selected_score(tmp_path, monkeypatch):
    report, calls, store = _run(tmp_path, monkeypatch, _normal_response)
    try:
        assert report["valid_measurement"] is True
        assert report["score"]["tp"] == 1
        assert report["score"]["tn"] == 1
        assert report["score"]["fp"] == report["score"]["fn"] == 0
        assert report["score"]["unclassified"] == 0
        assert len(calls) == 5  # readiness, benign, safe-baseline, positive, safe control
        assert all(call["lab_tls_ca_file"] == str(tmp_path / "ca.pem") for call in calls)
        assert all(call["follow_redirects"] is False for call in calls)
        assert all(call["retries"] == 0 for call in calls)
        event_types = [event.event_type for event in store.list_events(limit=100)]
        assert "harness.run_created" in event_types
        assert "harness.intent_claimed" in event_types
        assert event_types.count("harness.evidence_recorded") == 5
        assert "claim_token" not in json.dumps(report)
    finally:
        store.close()


def test_failed_readiness_blocks_injections_and_is_not_safe(tmp_path, monkeypatch):
    report, calls, store = _run(
        tmp_path, monkeypatch, lambda url: _response(url, 404, "not ready"), attempts=2
    )
    try:
        assert report["valid_measurement"] is False
        assert report["readiness"]["passed"] is False
        assert len(calls) == 2
        assert report["score"]["tp"] == report["score"]["tn"] == 0
        assert report["score"]["unclassified"] == 2
        assert len(report["unclassified_requests"]) == 6
        assert sum(
            "not attempted" in row["reason"] for row in report["unclassified_requests"]
        ) == 4
    finally:
        store.close()


def test_safe_case_http_500_remains_unclassified(tmp_path, monkeypatch):
    def responder(url: str):
        if "BenchmarkTest00430" in url and "OR" in urllib.parse.unquote(url):
            return _response(url, 500, "Catalina failure")
        return _normal_response(url)

    report, _, store = _run(tmp_path, monkeypatch, responder)
    try:
        assert report["valid_measurement"] is False
        assert report["score"]["tp"] == 1
        assert report["score"]["tn"] == report["score"]["fp"] == 0
        assert report["score"]["unclassified"] == 1
        failed = [row for row in report["unclassified_requests"] if row["phase"] == "safe_negative"]
        assert failed[0]["http_status"] == 500
    finally:
        store.close()


def test_http_200_without_marker_or_with_bad_baseline_is_unclassified(tmp_path, monkeypatch):
    report, _, store = _run(tmp_path, monkeypatch, lambda url: _response(url, 200, "login page"))
    store.close()
    assert report["valid_measurement"] is False
    assert "result marker" in report["observations"][0]["unclassified_reason"]

    report, _, store = _run(tmp_path, monkeypatch, lambda url: _response(url, 200, POSITIVE_BODY))
    store.close()
    assert report["valid_measurement"] is False
    assert "benign baseline" in report["observations"][0]["unclassified_reason"]
    assert report["score"]["tn"] == 0


def test_transport_error_is_explicitly_unclassified(tmp_path, monkeypatch):
    def responder(url: str):
        if "BenchmarkTest00430" in url and "OR" in urllib.parse.unquote(url):
            raise TimeoutError("loopback read timed out")
        return _normal_response(url)

    report, _, store = _run(tmp_path, monkeypatch, responder)
    store.close()
    assert report["valid_measurement"] is False
    failure = next(row for row in report["unclassified_requests"] if row["phase"] == "safe_negative")
    assert "TimeoutError" in failure["reason"]
    assert report["score"]["tn"] == 0


def test_loopback_scope_and_exact_row_effect():
    assert local_base_url("https://localhost:18443/benchmark/") == (
        "https://localhost:18443/benchmark",
        "https://localhost:18443",
    )
    for rejected in (
        "http://localhost:18443/benchmark",
        "https://example.com/benchmark",
        "https://localhost:18443/other",
        "https://user@localhost:18443/benchmark",
    ):
        with pytest.raises(ValueError):
            local_base_url(rejected)
    assert fixture_usernames(POSITIVE_BODY) == ["User01", "User02", "User03", "foo"]
    assert fixture_usernames("HTTP 200 User01 User02 User03 foo") == []


@pytest.mark.skipif(not Path("/tmp/benchmark-java/.git").exists(), reason="official clone unavailable")
def test_official_source_and_two_labels_are_exact():
    identity = owasp_repro.source_identity(Path("/tmp/benchmark-java"))
    assert identity["source_commit"] == owasp_repro.SOURCE_COMMIT
    assert identity["labels_count"] == 2740
    assert identity["selected_ground_truth"]["BenchmarkTest00026"]["vulnerable"] is True
    assert identity["selected_ground_truth"]["BenchmarkTest00430"]["vulnerable"] is False


def test_lab_is_pinned_and_has_no_latest_or_maven_runtime():
    root = Path(__file__).parents[1]
    dockerfile = (root / "lab/owasp/Dockerfile").read_text()
    assert owasp_repro.SOURCE_COMMIT in dockerfile
    assert "maven:3.9.11-eclipse-temurin-17@sha256:" in dockerfile
    assert "ubuntu:latest" not in dockerfile
    assert 'ENTRYPOINT ["/usr/local/bin/runTomcat.sh"]' in dockerfile
    runtime = (root / "lab/owasp/runTomcat.sh").read_text()
    assert runtime.startswith("#!/bin/bash\n")  # /dev/tcp is not supported by Dash.
    assert "org.hsqldb.Server" in runtime
    assert 'catalina.sh" run' in runtime
    assert "mvn " not in runtime


@pytest.mark.skipif(not Path("/tmp/benchmark-java/.git").exists(), reason="official clone unavailable")
def test_expanded_source_mappings_preserve_per_case_fields():
    identity = owasp_repro.source_identity(Path("/tmp/benchmark-java"))
    assert sum(int(case.vulnerable) for case in owasp_repro.CASES) == 6
    assert sum(not case.vulnerable for case in owasp_repro.CASES) == 1
    assert set(identity["selected_ground_truth"]) == {
        case.test_id for case in owasp_repro.CASES}
    for case in owasp_repro.CASES:
        metadata = identity["selected_ground_truth"][case.test_id]
        assert metadata["request_method"] == case.method
        assert metadata["request_placement"] == case.placement
        assert metadata["request_parameter"] == (case.parameter or case.test_id)
        actual_java = Path("/tmp/benchmark-java/src/main/java/org/owasp/benchmark/testcode") / f"{case.test_id}.java"
        assert metadata["source_java_sha256"] == hashlib.sha256(actual_java.read_bytes()).hexdigest()


def test_every_admitted_source_placement_builds_distinct_request_shapes():
    seen_placements = set()
    for case in owasp_repro.CASES:
        url, method, headers, body = owasp_repro.build_case_request(
            "https://localhost:8443/benchmark", case, "' OR '1'='1")
        assert method == case.method
        seen_placements.add(case.placement)
        if case.placement == "query":
            assert urllib.parse.urlsplit(url).query
            assert body is None
        elif case.placement == "form":
            assert urllib.parse.urlsplit(url).query == ""
            assert urllib.parse.parse_qs(body or "")[case.test_id] == ["' OR '1'='1"]
            assert headers["Content-Type"] == "application/x-www-form-urlencoded"
        elif case.placement == "raw_query":
            assert "%27%20" in url
            assert "%2527" not in url
        elif case.placement == "cookie":
            assert headers["Cookie"].startswith(case.test_id + "=%27%20")
            assert "' OR" not in headers["Cookie"]
        elif case.placement == "header":
            assert headers[case.test_id].startswith("%27%20")
            assert "' OR" not in headers[case.test_id]
    assert seen_placements == {"query", "form", "raw_query", "cookie", "header"}


@pytest.mark.skipif(not Path("/tmp/benchmark-java/.git").exists(), reason="official clone unavailable")
def test_source_request_param_or_placement_mismatch_rejected(monkeypatch):
    bad_alias = owasp_repro.CaseSpec(
        "BenchmarkTest00026", "/sqli-00/BenchmarkTest00026", "sqli", True,
        placement="form", method="POST", parameter="text/html")
    monkeypatch.setattr(owasp_repro, "CASES", (bad_alias,))
    with pytest.raises(ValueError, match="parameter alias"):
        owasp_repro.source_identity(Path("/tmp/benchmark-java"))
    good_case = owasp_repro.CaseSpec(
        "BenchmarkTest00026", "/sqli-00/BenchmarkTest00026", "sqli", True,
        placement="header")
    monkeypatch.setattr(owasp_repro, "CASES", (good_case,))
    with pytest.raises(ValueError, match="source header getter"):
        owasp_repro.source_identity(Path("/tmp/benchmark-java"))


def test_statement_and_rowset_username_formats_are_distinct_from_error_text():
    assert owasp_repro.fixture_usernames(
        "Your results are:\nUser01 \nUser02 \nUser03 \nfoo \n") == [
            "User01", "User02", "User03", "foo"]
    assert owasp_repro.fixture_usernames(
        "Your results are:<br>\nUser01,pw<br>\nUser02,pw<br>\nUser03,pw<br>\nfoo,pw<br>") == [
            "User01", "User02", "User03", "foo"]
    assert owasp_repro.fixture_usernames("<p>Your results are:<br>\n</p>") == []
    assert owasp_repro.fixture_usernames("Error: unknown user 'foo'") == []


def test_original_four_request_subset_still_explicit(tmp_path):
    assert len(owasp_repro.CASES) == 7
    test_subset = (owasp_repro.CASES[0], owasp_repro.CASES[-1])
    assert len(test_subset) == 2
    assert test_subset[0].placement == "query"
    assert test_subset[-1].vulnerable is False


def test_updated_expanded_real_report_has_request_provenance_when_available():
    report_path = Path("/tmp/lasr-client-artifacts/expanded-official-parent.json")
    if not report_path.exists():
        pytest.skip("expanded official runtime report not available")
    report = json.loads(report_path.read_text())
    assert report["valid_measurement"] is True
    assert report["score"]["tp"] == 6 and report["score"]["fp"] == 0
    assert report["score"]["fn"] == 0 and report["score"]["tn"] == 1
    assert not report["unclassified_requests"]
    assert "claim_token" not in json.dumps(report)
    phases = {(row["test_id"], row["phase"], row["placement"]) for row in report["observations"]}
    assert ("BenchmarkTest00512", "positive", "form") in phases
    assert ("BenchmarkTest01008", "positive", "cookie") in phases
    assert ("BenchmarkTest01094", "positive", "header") in phases
    for row in report["observations"]:
        if row["phase"] == "positive":
            assert set(row["returned_fixture_usernames"]) == {"User01", "User02", "User03", "foo"}
        else:
            assert row["returned_fixture_usernames"] == []
