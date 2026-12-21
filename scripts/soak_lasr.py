#!/usr/bin/env python3
"""Bounded local soak harness for LASR runtime surfaces.

Runs repeated event appends, evidence put/get, budget reserve/settle,
graph projection and snapshots, optional loopback tool calls and optional
dashboard HTTP requests. Emits one JSON summary and exits nonzero on
integrity errors or configured bound breaches.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from lasr.budget import BudgetLedger  # noqa: E402
from lasr.dashboard import DashboardServer  # noqa: E402
from lasr.graph import GraphProjection  # noqa: E402
from lasr.snapshots import SnapshotManager  # noqa: E402
from lasr.store import EventStore  # noqa: E402
from lasr.tools import HuntScope, ToolExecutor  # noqa: E402

DASHBOARD_GET_PATHS = (
    "/api/health",
    "/api/state",
    "/api/coverage",
    "/api/graph",
    "/api/approvals",
    "/api/steering",
)
RUN_ID = "soak-run"


def _rss_bytes() -> int:
    try:
        with open("/proc/self/statm", "r", encoding="ascii") as handle:
            fields = handle.read().split()
        page_size = int(os.sysconf("SC_PAGE_SIZE"))
        return int(fields[1]) * page_size
    except (OSError, ValueError, IndexError):
        import resource

        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _db_sizes(db_path: Path) -> dict[str, int]:
    main = _file_size(db_path)
    wal = _file_size(Path(str(db_path) + "-wal"))
    shm = _file_size(Path(str(db_path) + "-shm"))
    return {
        "db_bytes": main,
        "wal_bytes": wal,
        "shm_bytes": shm,
        "total_db_bytes": main + wal + shm,
    }


def _get_json(url: str, timeout: float = 10.0) -> tuple[int, Any]:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def _post_json(url: str, payload: dict[str, Any],
               timeout: float = 10.0) -> tuple[int, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


class _LoopbackLab:
    """Tiny loopback HTTP target for optional tool-executor soak calls."""

    def __init__(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = b"soak-lab-ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)


def _dashboard_phase(server: DashboardServer, requests: int,
                     samples: list[str]) -> tuple[int, int]:
    done = 0
    failures = 0
    base = server.base_url
    for index in range(requests):
        try:
            if index % 6 == 5:
                status, body = _post_json(base + "/api/steer", {
                    "command": "message",
                    "text": f"soak message {index}"})
                if status != 200 or not body.get("queued"):
                    failures += 1
                request_id = f"soak-req-{index}"
                server.control.approvals.request({
                    "request_id": request_id,
                    "tool": "write_file",
                    "risk_level": "medium",
                    "arguments": {"path": "soak.txt"},
                })
                status, body = _post_json(
                    base + f"/api/approvals/{request_id}",
                    {"approved": index % 12 == 5, "reason": "soak"})
                if status != 200 or not body.get("decided"):
                    failures += 1
            else:
                path = DASHBOARD_GET_PATHS[
                    index % len(DASHBOARD_GET_PATHS)]
                status, body = _get_json(base + path)
                if status != 200 or not isinstance(body, (dict, list)):
                    failures += 1
            done += 1
        except (OSError, ValueError, urllib.error.URLError) as exc:
            failures += 1
            done += 1
            if len(samples) < 5:
                samples.append(f"dashboard:{type(exc).__name__}:{exc}")
    return done, failures


def run_soak(args: argparse.Namespace) -> dict[str, Any]:
    temp: tempfile.TemporaryDirectory[str] | None = None
    if args.db:
        db_path = Path(args.db).expanduser().resolve()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        workspace_root = db_path.parent / f"{db_path.stem}-soak-workspace"
        workspace_root.mkdir(parents=True, exist_ok=True)
    else:
        temp = tempfile.TemporaryDirectory(prefix="lasr-soak-")
        base = Path(temp.name)
        db_path = base / "soak.db"
        workspace_root = base / "workspace"
        workspace_root.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    errors = 0
    integrity_errors = 0
    samples: list[str] = []
    evidence_puts = 0
    budget_settled = 0
    snapshots_created = 0
    graph_nodes = 0
    graph_edges = 0
    dashboard_done = 0
    dashboard_errors = 0
    tool_calls = 0
    tool_errors = 0
    chain_ok = False
    chain_first_bad: int | None = None
    event_count = 0
    rss_start = _rss_bytes()
    rss_end = rss_start
    sizes = {"db_bytes": 0, "wal_bytes": 0, "shm_bytes": 0,
             "total_db_bytes": 0}
    budget_summary: dict[str, Any] = {}

    store: EventStore | None = None
    dashboard: DashboardServer | None = None
    lab: _LoopbackLab | None = None
    try:
        store = EventStore(db_path, evidence_key=args.evidence_key or None)
        store.append("hunt.started", {
            "run_id": RUN_ID, "goal": "bounded local soak",
            "target": "http://127.0.0.1:9", "scope": ["127.0.0.1"],
            "mode": "team", "workspace": str(workspace_root)})
        ledger = BudgetLedger(store)
        graph = GraphProjection(store, graph_kind="soak")
        snapshots = SnapshotManager(store)
        snapshot_every = (
            max(1, args.iterations // args.snapshots)
            if args.snapshots > 0 and args.iterations > 0 else 0)

        rss_start = _rss_bytes()
        for iteration in range(1, args.iterations + 1):
            try:
                store.append("soak.tick", {
                    "run_id": RUN_ID, "iteration": iteration})
                content = (
                    f"soak-evidence-{iteration:06d}-"
                    f"{'x' * (iteration % 17)}").encode("utf-8")
                digest = store.put_evidence(
                    content, "text/plain", run_id=RUN_ID, tool="soak")
                evidence_puts += 1
                if store.get_evidence(digest) != content:
                    integrity_errors += 1
                    if len(samples) < 5:
                        samples.append(f"evidence-mismatch:{iteration}")
                reservation = ledger.reserve(
                    RUN_ID, "soak-provider",
                    estimated_cost_usd=0.00001,
                    estimated_input_tokens=8,
                    estimated_output_tokens=8)
                ledger.settle(
                    reservation, model="soak-model", input_tokens=8,
                    output_tokens=8, cost_usd=0.00001)
                budget_settled += 1
                node_id = f"soak-node-{iteration}"
                store.append("graph.node.upserted", {
                    "graph_kind": "soak", "node_id": node_id,
                    "node_type": "soak_node", "label": f"node {iteration}",
                    "attributes": {"iteration": iteration}})
                if iteration > 1:
                    store.append("graph.edge.upserted", {
                        "graph_kind": "soak",
                        "source_id": f"soak-node-{iteration - 1}",
                        "target_id": node_id, "relation": "next",
                        "attributes": {"iteration": iteration}})
                graph.project_pending()
                if snapshot_every and (
                        iteration % snapshot_every == 0
                        or iteration == args.iterations):
                    snapshot_id = snapshots.create(
                        "soak", {"iteration": iteration,
                                 "events": iteration})
                    snapshots_created += 1
                    if not snapshots.verify(snapshot_id):
                        integrity_errors += 1
                        if len(samples) < 5:
                            samples.append(
                                f"snapshot-invalid:{snapshot_id}")
            except Exception as exc:  # noqa: BLE001 - report bounded soak failure
                errors += 1
                if len(samples) < 5:
                    samples.append(
                        f"iteration:{iteration}:{type(exc).__name__}:{exc}")
                break

        graph_state = graph.export_state()
        graph_nodes = len(graph_state["nodes"])
        graph_edges = len(graph_state["edges"])
        budget_summary = ledger.summary(objective_id=RUN_ID)

        if args.dashboard_requests > 0:
            control_dir = workspace_root / "control"
            dashboard = DashboardServer(
                db_path, host="127.0.0.1", port=0, run_id=RUN_ID,
                control_dir=control_dir, poll_interval=0.05,
                evidence_key=args.evidence_key or None).start()
            try:
                dashboard_done, dashboard_errors = _dashboard_phase(
                    dashboard, args.dashboard_requests, samples)
            finally:
                dashboard.close()
                dashboard = None

        if args.tool_calls > 0:
            lab = _LoopbackLab()
            executor = ToolExecutor(
                store=store, run_id=RUN_ID,
                workspace=workspace_root / "tools",
                scope=HuntScope.build(lab.base), sandbox_backend="none")
            for index in range(args.tool_calls):
                result = executor.execute("http_request", {
                    "method": "GET",
                    "url": f"{lab.base}/soak/{index}"})
                tool_calls += 1
                if result.get("status") != 200 \
                        or not result.get("evidence_sha256"):
                    tool_errors += 1
                    if len(samples) < 5:
                        samples.append(
                            f"tool:{index}:{result.get('error') or result.get('status')}")
            lab.close()
            lab = None

        chain_ok, chain_first_bad = store.verify_chain()
        events = store.list_events(limit=10_000_000)
        event_count = len(events)
        if not chain_ok:
            integrity_errors += 1
            if len(samples) < 5:
                samples.append(f"chain-invalid:{chain_first_bad}")
        if event_count and events[-1].seq != event_count:
            integrity_errors += 1
            if len(samples) < 5:
                samples.append("event-sequence-gap")
        if graph_nodes != args.iterations:
            integrity_errors += 1
            if len(samples) < 5:
                samples.append(
                    f"graph-node-count:{graph_nodes}!={args.iterations}")
        expected_edges = max(0, args.iterations - 1)
        if graph_edges != expected_edges:
            integrity_errors += 1
            if len(samples) < 5:
                samples.append(
                    f"graph-edge-count:{graph_edges}!={expected_edges}")
        if int(budget_summary.get("calls", 0)) != budget_settled:
            integrity_errors += 1
            if len(samples) < 5:
                samples.append(
                    f"budget-count:{budget_summary.get('calls')}!={budget_settled}")
        rss_end = _rss_bytes()
        sizes = _db_sizes(db_path)
    except Exception as exc:  # noqa: BLE001 - harness must emit JSON summary
        errors += 1
        if len(samples) < 5:
            samples.append(f"harness:{type(exc).__name__}:{exc}")
        if store is not None:
            try:
                chain_ok, chain_first_bad = store.verify_chain()
            except Exception:  # noqa: BLE001
                chain_ok = False
    finally:
        if lab is not None:
            lab.close()
        if dashboard is not None:
            dashboard.close()
        if store is not None:
            try:
                store.close()
            except Exception:  # noqa: BLE001
                errors += 1
        if temp is not None:
            temp.cleanup()

    rss_growth = max(0, rss_end - rss_start)
    bounds = {
        "max_rss_growth_mb": args.max_rss_growth_mb,
        "max_db_mb": args.max_db_mb,
        "max_wal_mb": args.max_wal_mb,
    }
    bounds_ok = True
    if args.max_rss_growth_mb > 0 \
            and rss_growth > args.max_rss_growth_mb * 1024 * 1024:
        bounds_ok = False
    if args.max_db_mb > 0 \
            and sizes["total_db_bytes"] > args.max_db_mb * 1024 * 1024:
        bounds_ok = False
    if args.max_wal_mb > 0 \
            and sizes["wal_bytes"] > args.max_wal_mb * 1024 * 1024:
        bounds_ok = False
    ok = (errors == 0 and integrity_errors == 0 and chain_ok
          and bounds_ok and dashboard_errors == 0 and tool_errors == 0)
    return {
        "ok": ok,
        "iterations": args.iterations,
        "events": event_count,
        "evidence_puts": evidence_puts,
        "budget_settled": budget_settled,
        "budget_calls": int(budget_summary.get("calls", 0)),
        "budget_cost_usd": float(budget_summary.get("cost_usd", 0.0)),
        "snapshots_created": snapshots_created,
        "graph_nodes": graph_nodes,
        "graph_edges": graph_edges,
        "dashboard_requests": dashboard_done,
        "dashboard_errors": dashboard_errors,
        "tool_calls": tool_calls,
        "tool_errors": tool_errors,
        "chain_ok": chain_ok,
        "chain_first_bad_seq": chain_first_bad,
        "errors": errors,
        "integrity_errors": integrity_errors,
        "error_samples": samples,
        "rss_start_bytes": rss_start,
        "rss_end_bytes": rss_end,
        "rss_growth_bytes": rss_growth,
        "db_bytes": sizes["db_bytes"],
        "wal_bytes": sizes["wal_bytes"],
        "shm_bytes": sizes["shm_bytes"],
        "total_db_bytes": sizes["total_db_bytes"],
        "bounds": bounds,
        "bounds_ok": bounds_ok,
        "duration_seconds": round(time.monotonic() - started, 4),
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Bounded local soak harness for LASR runtime controls.")
    parser.add_argument(
        "--iterations", type=int, default=500,
        help="core event/evidence/budget/graph loop iterations (default 500)")
    parser.add_argument(
        "--db", default="",
        help="SQLite ledger path (default: temporary directory)")
    parser.add_argument(
        "--evidence-key", default="",
        help="evidence-at-rest encryption key (default: env/plaintext)")
    parser.add_argument(
        "--snapshots", type=int, default=5,
        help="snapshots spread across the core loop; 0 disables (default 5)")
    parser.add_argument(
        "--dashboard-requests", type=int, default=12,
        help="dashboard HTTP requests; 0 disables the dashboard phase")
    parser.add_argument(
        "--tool-calls", type=int, default=0,
        help="loopback http_request tool calls through ToolExecutor")
    parser.add_argument(
        "--max-rss-growth-mb", type=float, default=256.0,
        help="RSS growth bound in MiB; 0 disables (default 256)")
    parser.add_argument(
        "--max-db-mb", type=float, default=256.0,
        help="total ledger file size bound in MiB; 0 disables (default 256)")
    parser.add_argument(
        "--max-wal-mb", type=float, default=64.0,
        help="WAL file size bound in MiB; 0 disables (default 64)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    summary = run_soak(args)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
