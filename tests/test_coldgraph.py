import json
import subprocess
import sys

from lasr.coldgraph import build_coldgraph, expand_digest, format_coldgraph
from lasr.store import EventStore


def _store(tmp_path):
    store = EventStore(tmp_path / "cg.db")
    for i in range(4):
        store.append("hunt.fact", {"run_id": "cg-1", "text": f"fact-{i}"})
    store.append("gate.decision", {"run_id": "cg-1", "risk_level": "low"})
    store.close()
    return tmp_path / "cg.db"


def test_coldgraph_digest_and_expand_roundtrip(tmp_path):
    path = _store(tmp_path)
    store = EventStore(path)
    try:
        report = build_coldgraph(store, "cg-1")
    finally:
        store.close()
    assert report["run_id"] == "cg-1" and report["events"] == 5
    assert report["digest_id"]
    assert report["clusters"]["hunt"]["events"] == 4
    assert report["clusters"]["gate"]["events"] == 1
    ref = report["clusters"]["gate"]["refs"][0]
    store = EventStore(path)
    try:
        expanded = expand_digest(store, report, ref)
    finally:
        store.close()
    assert len(expanded) == 1
    assert expanded[0]["event_type"] == "gate.decision"
    assert "coldgraph:" in format_coldgraph(report)


def test_coldgraph_unknown_ref_and_bounds(tmp_path):
    path = _store(tmp_path)
    store = EventStore(path)
    try:
        report = build_coldgraph(store, "cg-1", max_events=2)
        assert report["events"] == 2
        import pytest
        with pytest.raises(ValueError, match="unknown digest"):
            expand_digest(store, report, "nope:999")
    finally:
        store.close()


def test_coldgraph_cli_digest_and_expand(tmp_path):
    path = _store(tmp_path)
    cmd = [sys.executable, "-m", "lasr.cli", "coldgraph",
           "--db", str(path), "--run-id", "cg-1"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True)
    assert "coldgraph:" in out.stdout
    js = subprocess.run(cmd + ["--json"], capture_output=True, text=True,
                        check=True)
    report = json.loads(js.stdout)
    ref = report["clusters"]["gate"]["refs"][0]
    expanded = subprocess.run(cmd + ["--expand", ref, "--json"],
                              capture_output=True, text=True, check=True)
    assert json.loads(expanded.stdout)[0]["event_type"] == "gate.decision"
