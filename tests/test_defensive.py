"""Hermetic tests for Layer-2 defensive pack (candidate rules, 0-FP gate)."""
from __future__ import annotations

import json
import os
import subprocess
import sys

from lasr.defensive import build_defensive_pack
from lasr.store import EventStore


def _store(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {"run_id": "run-1", "goal": "g",
                                  "target": "https://lab.test/",
                                  "scope": ["lab.test"]})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f1", "status": "confirmed",
        "title": "SQL injection in /api/search", "severity": "high",
        "evidence_sha256": "a" * 64,
        "evidence_quote": "UNION SELECT password",
        "replay_request": {
            "method": "POST", "url": "https://lab.test/api/search?q=UNIONSELECT",
            "headers": {"Content-Type": "application/json"},
            "body": '{"q": "UNION SELECT password FROM users"}'}})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f2", "status": "held",
        "title": "unverified candidate", "severity": "low",
        "replay_request": {"method": "GET", "url": "https://lab.test/x",
                           "body": "secret-token"}})
    return store


_CLEAN = [{"method": "POST", "url": "https://lab.test/api/search?q=hello",
           "headers": {"Content-Type": "application/json"},
           "body": '{"q": "hello world"}', "label": "legit-search"}]
_FP = [{"method": "POST", "url": "https://lab.test/api/search?q=UNIONSELECT",
        "headers": {"Content-Type": "application/json"},
        "body": '{"q": "UNION SELECT password FROM users"}',
        "label": "looks-like-attack-but-legit"}]


def test_candidate_passes_with_zero_false_positives(tmp_path):
    store = _store(tmp_path)
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=_CLEAN,
                                include_patterns=True)
    assert pack["summary"]["candidates"] == 1  # held finding excluded
    candidate = pack["candidates"][0]
    assert candidate["validation"]["verdict"] == "pass_zero_fp"
    assert "union" in candidate["pattern"]["body_contains"]
    assert pack["summary"]["rules_emitted"] == 1
    assert pack["rules"][0]["source_finding_id"] == "f1"
    store.close()


def test_candidate_rejected_on_false_positive(tmp_path):
    store = _store(tmp_path)
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=_FP)
    assert pack["candidates"][0]["validation"]["verdict"] == "reject_fp"
    assert pack["candidates"][0]["validation"]["false_positive_labels"] == [
        "looks-like-attack-but-legit"]
    assert pack["summary"]["rules_emitted"] == 0
    store.close()


def test_no_traffic_emits_no_rules(tmp_path):
    store = _store(tmp_path)
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=[])
    assert pack["candidates"][0]["validation"]["verdict"] == "no_traffic"
    assert pack["rules"] == []
    store.close()


def test_unverifiable_body_blocks_rule(tmp_path):
    store = _store(tmp_path)
    traffic = [{"method": "POST",
                "url": "https://lab.test/api/search?q=UNIONSELECT",
                "headers": {"Content-Type": "application/json"},
                "body": None, "label": "proxy-recording-no-body"}]
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=traffic)
    assert pack["candidates"][0]["validation"]["verdict"] == "unverifiable"
    assert pack["rules"] == []
    store.close()


def test_defensive_pack_cli(tmp_path):
    store = _store(tmp_path)
    db = tmp_path / "lasr.db"
    store.close()
    traffic_path = tmp_path / "traffic.json"
    traffic_path.write_text(json.dumps(_CLEAN), encoding="utf-8")
    out_path = tmp_path / "pack.json"
    env = {**os.environ}
    result = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "defensive-pack", "--db", str(db),
         "--run-id", "run-1", "--traffic-file", str(traffic_path),
         "--out", str(out_path)],
        capture_output=True, text=True, env=env)
    assert result.returncode == 0, result.stderr
    pack = json.loads(out_path.read_text(encoding="utf-8"))
    assert pack["summary"]["rules_emitted"] == 1
    store = EventStore(db)
    built = [e.payload for e in store.list_events(limit=100)
             if e.event_type == "defensive.pack_built"]
    assert len(built) == 1 and built[0]["run_id"] == "run-1"
    store.close()


def test_candidate_matches_its_own_source_request_including_encoded_query(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {"run_id": "run-1", "goal": "g",
                                  "target": "https://lab.test/",
                                  "scope": ["lab.test"]})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f-encoded", "status": "confirmed",
        "title": "encoded query finding", "severity": "medium",
        "replay_request": {
            "method": "GET",
            "url": "https://lab.test/search?q=hello%20world&next=%2Fadmin"}})
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=[
        {"method": "GET", "url": "https://lab.test/health", "label": "health"}])
    assert pack["summary"]["candidates"] == 1
    assert pack["summary"]["rules_emitted"] == 1
    store.close()


def test_pack_default_omits_raw_pattern_values(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {"run_id": "run-1", "goal": "g",
                                  "target": "https://lab.test/",
                                  "scope": ["lab.test"]})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f-secret", "status": "confirmed",
        "title": "secret finding", "severity": "high",
        "evidence_sha256": "a" * 64,
        "replay_request": {
            "method": "POST",
            "url": "https://lab.test/api/do?token=prodtoken12345",
            "headers": {"X-API-Key": "secret-api-key-abc123",
                        "Content-Type": "application/json"},
            "body": '{"password": "dont-export-this-secret", "q": "test"}'}})
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=[
        {"method": "POST", "url": "https://lab.test/api/do?token=other",
         "headers": {"X-API-Key": "other-key",
                     "Content-Type": "application/json"},
         "body": '{"password": "other", "q": "test"}', "label": "legit"}])
    serialized = json.dumps(pack)
    for secret in ("prodtoken12345", "secret-api-key-abc123",
                   "dont-export-this-secret"):
        assert secret not in serialized
    assert pack["summary"]["rules_emitted"] == 1
    assert "match" not in pack["rules"][0]
    assert pack["rules"][0]["pattern_sha256"]
    full = build_defensive_pack(store, "run-1", legitimate_traffic=[
        {"method": "POST", "url": "https://lab.test/api/do?token=other",
         "headers": {"X-API-Key": "other-key",
                     "Content-Type": "application/json"},
         "body": '{"password": "other", "q": "test"}', "label": "legit"}],
        include_patterns=True)
    assert "match" in full["rules"][0]
    assert "prodtoken12345" in json.dumps(full)
    store.close()


def test_defensive_pack_scopes_findings_to_exact_run(tmp_path):
    store = _store(tmp_path)
    for fid, run_id in (("f-norun", None), ("f-other", "run-2")):
        payload = {"id": fid, "status": "confirmed",
                   "title": "leaked finding", "severity": "high",
                   "replay_request": {"method": "GET",
                                      "url": "https://lab.test/api/other?id=1"}}
        if run_id:
            payload["run_id"] = run_id
        store.append("hunt.finding", payload)
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=_CLEAN)
    assert pack["summary"]["candidates"] == 1
    assert pack["candidates"][0]["source_finding_id"] == "f1"
    store.close()


def test_reviewer_downgrade_excludes_candidate(tmp_path):
    store = _store(tmp_path)
    store.append("finding.reviewed", {
        "run_id": "run-1", "finding_id": "f1", "verdict": "downgrade_held",
        "reasons": ["evidence does not prove impact"]})
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=_CLEAN)
    assert pack["summary"]["candidates"] == 0
    assert pack["rules"] == []
    store.close()


def test_upgraded_finding_becomes_candidate(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {"run_id": "run-1", "goal": "g",
                                  "target": "https://lab.test/",
                                  "scope": ["lab.test"]})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f-held", "status": "held",
        "title": "held then confirmed", "severity": "high",
        "replay_request": {"method": "GET",
                           "url": "https://lab.test/api/items?id=7"}})
    store.append("hunt.finding_upgraded", {
        "run_id": "run-1", "id": "f-dup", "status": "duplicate",
        "duplicate_of": "f-held", "existing_status": "confirmed",
        "title": "held then confirmed", "severity": "high",
        "evidence_sha256": "b" * 64,
        "replay_request": {"method": "GET",
                           "url": "https://lab.test/api/items?id=7"}})
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=[
        {"method": "GET", "url": "https://lab.test/health", "label": "health"}])
    assert pack["summary"]["candidates"] == 1
    assert pack["rules"][0]["source_finding_id"] == "f-held"
    store.close()


def test_false_positive_label_does_not_leak_url(tmp_path):
    store = _store(tmp_path)
    traffic = [{"method": "POST",
                "url": "https://lab.test/api/search?q=UNIONSELECT&token=leakme",
                "headers": {"Content-Type": "application/json"},
                "body": '{"q": "UNION SELECT password FROM users"}'}]
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=traffic)
    assert pack["candidates"][0]["validation"]["verdict"] == "reject_fp"
    assert "leakme" not in json.dumps(pack)
    store.close()


def test_quarantined_decoy_finding_is_not_a_candidate(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    store.append("hunt.started", {"run_id": "run-1", "goal": "g",
                                  "target": "https://lab.test/",
                                  "scope": ["lab.test"]})
    store.append("hunt.finding", {
        "run_id": "run-1", "id": "f-decoy", "status": "confirmed",
        "intent_id": "i-decoy", "title": "decoy finding", "severity": "high",
        "replay_request": {"method": "GET",
                           "url": "https://lab.test/api/decoy?id=1"}})
    store.append("honeypot.findings_quarantined", {
        "run_id": "run-1", "intent_id": "i-decoy",
        "reason": "suspected decoy"})
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=[
        {"method": "GET", "url": "https://lab.test/health", "label": "health"}])
    assert pack["summary"]["candidates"] == 0
    assert pack["rules"] == []
    store.close()


def test_pack_file_written_with_owner_only_permissions(tmp_path):
    from lasr.defensive import write_defensive_pack
    store = _store(tmp_path)
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=_CLEAN)
    out = write_defensive_pack(pack, tmp_path / "nested" / "pack.json")
    assert (out.stat().st_mode & 0o777) == 0o600
    store.close()

def test_query_match_requires_a_complete_decoded_pair():
    from lasr.defensive import match_candidate
    pattern = {"method": "GET", "path": "/search",
               "query_contains": ["q=UNIONSELECT"],
               "body_contains": [], "header_contains": {}}
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/search?q=UNIONSELECTED"}) == "no_match"
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/search?xq=UNIONSELECT"}) == "no_match"
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/search?q=UNIONSELECT"}) == "match"
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/search?q=hello&q=UNIONSELECT"}) == "match"
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/search?q=hello+world"}) == "no_match"

def test_body_token_matching_respects_token_boundaries(tmp_path):
    store = _store(tmp_path)
    traffic = [{"method": "POST",
                "url": "https://lab.test/api/search?q=UNIONSELECT",
                "headers": {"Content-Type": "application/json"},
                "body": '{"q": "reunion select password from users"}',
                "label": "legit-reunion"}]
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=traffic)
    assert pack["candidates"][0]["validation"]["verdict"] == "pass_zero_fp"
    assert pack["summary"]["rules_emitted"] == 1
    store.close()

def test_encoded_path_and_dot_segments_are_canonicalized():
    from lasr.defensive import match_candidate
    pattern = {"method": "GET", "path": "/api/search",
               "query_contains": [], "body_contains": [], "header_contains": {}}
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/api/%73earch"}) == "match"
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/api/x/../search"}) == "match"
    assert match_candidate(pattern, {
        "method": "GET", "url": "https://lab.test/api/search/extra"}) == "no_match"

def test_content_type_matches_media_type_case_and_parameters():
    from lasr.defensive import match_candidate
    pattern = {"method": "POST", "path": "/api/do",
               "query_contains": [], "body_contains": [],
               "header_contains": {"Content-Type": "application/json"}}
    assert match_candidate(pattern, {
        "method": "POST", "url": "https://lab.test/api/do",
        "headers": {"content-type": " Application/JSON; charset=utf-8 "},
        "body": ""}) == "match"
    assert match_candidate(pattern, {
        "method": "POST", "url": "https://lab.test/api/do",
        "headers": {"content-type": "text/plain"}, "body": ""}) == "no_match"
