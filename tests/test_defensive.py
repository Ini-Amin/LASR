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
    pack = build_defensive_pack(store, "run-1", legitimate_traffic=_CLEAN)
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
