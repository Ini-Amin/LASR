"""Bounded soak tests: ledger, evidence, budgets, snapshots, dashboard."""
from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

from lasr.dashboard import DashboardServer
from lasr.store import EventStore

REPO_ROOT = Path(__file__).resolve().parent.parent
PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
              "http_proxy", "https_proxy", "all_proxy")


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in PROXY_VARS:
        env.pop(key, None)
    return env


def _get_json(url: str, timeout: float = 10.0):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def _post_json(url: str, payload: dict, timeout: float = 10.0):
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def test_event_evidence_soak_hash_chain_wal_bound_and_no_loss(tmp_path):
    db = tmp_path / "soak.db"
    store = EventStore(db)
    contents: dict[str, bytes] = {}
    try:
        for index in range(1000):
            store.append("soak.event", {
                "run_id": "run-soak", "index": index,
                "text": "payload-" + "a" * (index % 19)})
            content = f"evidence-{index:04d}".encode() + b"z" * (index % 11)
            digest = store.put_evidence(content, "text/plain",
                                        run_id="run-soak",
                                        tool="http_request")
            contents[digest] = content
        assert len(contents) == 1000
        for digest, content in contents.items():
            assert store.get_evidence(digest) == content
        assert store.verify_chain() == (True, None)
        events = store.list_events(limit=10_000)
        assert len(events) == 2000
        assert [event.seq for event in events] == list(range(1, 2001))
        counts: dict[str, int] = {}
        for event in events:
            counts[event.event_type] = counts.get(event.event_type, 0) + 1
        assert counts == {"soak.event": 1000, "evidence.stored": 1000}
        wal = Path(str(db) + "-wal")
        wal_size = wal.stat().st_size if wal.exists() else 0
        assert wal_size <= 16 * 1024 * 1024
        assert db.stat().st_size + wal_size <= 64 * 1024 * 1024
    finally:
        store.close()

    reopened = EventStore(db)
    try:
        assert reopened.verify_chain() == (True, None)
        digest, content = next(iter(contents.items()))
        assert reopened.get_evidence(digest) == content
    finally:
        reopened.close()


def test_soak_harness_cli_reports_clean_json_and_fails_on_bound_breach(
        tmp_path):
    script = REPO_ROOT / "scripts" / "soak_lasr.py"
    db = tmp_path / "harness.db"
    result = subprocess.run(
        [sys.executable, str(script), "--iterations", "40",
         "--dashboard-requests", "12", "--tool-calls", "3",
         "--snapshots", "2", "--db", str(db),
         "--evidence-key", "soak-key"],
        capture_output=True, text=True, timeout=120, env=_clean_env())
    assert result.returncode == 0, result.stderr + result.stdout
    summary = json.loads(result.stdout)
    assert summary["ok"] is True
    assert summary["iterations"] == 40
    assert summary["evidence_puts"] == 40
    assert summary["budget_settled"] == 40
    assert summary["budget_calls"] == 40
    assert summary["graph_nodes"] == 40
    assert summary["graph_edges"] == 39
    assert summary["snapshots_created"] == 2
    assert summary["dashboard_requests"] == 12
    assert summary["dashboard_errors"] == 0
    assert summary["tool_calls"] == 3
    assert summary["tool_errors"] == 0
    assert summary["events"] >= 1 + 40 * 4 + 3
    assert summary["chain_ok"] is True
    assert summary["errors"] == 0
    assert summary["integrity_errors"] == 0
    assert summary["bounds_ok"] is True
    assert summary["rss_growth_bytes"] >= 0
    assert summary["duration_seconds"] > 0
    assert db.stat().st_size > 0
    assert db.stat().st_mode & 0o777 == 0o600

    breach_db = tmp_path / "breach.db"
    breached = subprocess.run(
        [sys.executable, str(script), "--iterations", "2",
         "--dashboard-requests", "0", "--tool-calls", "0",
         "--snapshots", "1", "--db", str(breach_db),
         "--max-db-mb", "0.000001"],
        capture_output=True, text=True, timeout=120, env=_clean_env())
    assert breached.returncode == 1
    payload = json.loads(breached.stdout)
    assert payload["ok"] is False
    assert payload["bounds_ok"] is False
    assert payload["chain_ok"] is True


def test_dashboard_concurrent_requests_and_no_event_loss(tmp_path):
    db = tmp_path / "dash-soak.db"
    store = EventStore(db)
    store.append("hunt.started", {
        "run_id": "run-dash", "goal": "dashboard soak",
        "target": "http://127.0.0.1:9", "scope": ["127.0.0.1"]})
    for index in range(100):
        store.append("soak.seed", {"run_id": "run-dash", "index": index})
    server = DashboardServer(
        db, host="127.0.0.1", port=0, control_dir=tmp_path / "control",
        run_id="run-dash", poll_interval=0.05).start()
    failures: list[str] = []
    write_errors: list[str] = []
    endpoints = ("/api/health", "/api/state", "/api/coverage",
                 "/api/graph", "/api/approvals", "/api/steering",
                 "/api/workspace?run_id=run-dash")
    for worker_id in range(8):
        server.control.approvals.request({
            "request_id": f"soak-approval-{worker_id}",
            "tool": "write_file", "risk_level": "medium",
            "arguments": {"path": "a.txt"}})

    def worker(worker_id: int) -> None:
        base = server.base_url
        for index in range(8):
            try:
                path = endpoints[(worker_id + index) % len(endpoints)]
                status, _body = _get_json(base + path)
                if status != 200:
                    failures.append(f"GET {path}:{status}")
                if index == 3:
                    status, body = _post_json(
                        base + "/api/steer",
                        {"command": "message",
                         "text": f"msg-{worker_id}"})
                    if status != 200 or not body.get("queued"):
                        failures.append(f"POST steer:{status}")
                    status, body = _post_json(
                        base + f"/api/approvals/soak-approval-{worker_id}",
                        {"approved": True, "reason": "soak"})
                    if status != 200 or not body.get("decided"):
                        failures.append(f"POST approve:{status}")
            except Exception as exc:  # noqa: BLE001 - collect client failures
                failures.append(f"{type(exc).__name__}:{exc}")

    def writer() -> None:
        for index in range(100):
            try:
                store.append("soak.live", {
                    "run_id": "run-dash", "index": index})
            except Exception as exc:  # noqa: BLE001 - collect write failures
                write_errors.append(f"{type(exc).__name__}:{exc}")

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=9) as pool:
            futures = [pool.submit(worker, worker_id)
                       for worker_id in range(8)]
            futures.append(pool.submit(writer))
            for future in futures:
                future.result(timeout=60)
        assert not failures, failures[:5]
        assert not write_errors, write_errors[:5]

        status, approvals = _get_json(server.base_url + "/api/approvals")
        assert status == 200
        assert approvals["pending"] == []
        for worker_id in range(8):
            decision = server.control.approvals.decision(
                f"soak-approval-{worker_id}")
            assert decision is not None and decision["approved"] is True

        status, steering = _get_json(server.base_url + "/api/steering")
        assert status == 200
        pending_texts = {item["text"] for item in steering["pending"]}
        assert pending_texts == {f"msg-{worker_id}"
                                 for worker_id in range(8)}

        events = store.list_events(limit=10_000)
        assert len(events) == 201
        assert [event.seq for event in events] == list(range(1, 202))
        written = {event.payload.get("index") for event in events
                   if event.event_type == "soak.live"}
        assert written == set(range(100))
        assert store.verify_chain() == (True, None)
    finally:
        server.close()
        store.close()
