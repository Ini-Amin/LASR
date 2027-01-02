"""Tests for persistent session jars, observe_batch, recipe default session, and lifecycle hints."""
from __future__ import annotations

import http.server
import json
import socketserver
import stat
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from lasr.harness import HarnessAdapter, HarnessError
from lasr.harness_mcp import INSTRUCTIONS, TOOLS, HarnessMCPServer
from lasr.network_guard import NetworkGuard
from lasr.probe_recipe import run_probe_recipe
from lasr.store import EventStore
from lasr.traffic_replay import PersistentJarStore

COOKIE_VALUE = "secret-cookie-val"


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LoopbackLab:
    """Tiny stateful HTTP target: login cookies, 410 gone page, request counter."""

    def __init__(self) -> None:
        self.hits: dict[str, int] = {}
        self.arrivals: list[float] = []
        self._lock = threading.Lock()
        lab = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, code: int, payload: bytes,
                      headers: dict[str, str] | None = None) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(payload)

            def _record(self) -> None:
                path = self.path.split("?", 1)[0]
                with lab._lock:
                    lab.hits[path] = lab.hits.get(path, 0) + 1
                    lab.arrivals.append(time.monotonic())

            def do_POST(self) -> None:
                self._record()
                if self.path == "/login":
                    self._send(200, b'{"ok":true}',
                               {"Set-Cookie": f"sid={COOKIE_VALUE}; Path=/"})
                    return
                self._send(404, b'{"error":"not_found"}')

            def do_GET(self) -> None:
                self._record()
                if self.path == "/whoami":
                    if f"sid={COOKIE_VALUE}" in (self.headers.get("Cookie") or ""):
                        self._send(200, b'{"user":"alice"}')
                    else:
                        self._send(401, b'{"error":"unauthorized"}')
                    return
                if self.path == "/gone":
                    self._send(410, b"<html>This lab instance has stopped</html>")
                    return
                if self.path == "/stopped200":
                    self._send(200, b"<html>This lab instance has stopped</html>")
                    return
                if self.path == "/forbidden":
                    self._send(403, b'{"error":"forbidden"}')
                    return
                if self.path in {"/ok", "/ok2", "/ok3"}:
                    self._send(200, b'{"ok":true}')
                    return
                self._send(404, b'{"error":"not_found"}')

        self.server = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@pytest.fixture()
def lab(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LASR_ALLOW_PRIVATE_NETWORKS", "1")
    server = LoopbackLab()
    try:
        yield server
    finally:
        server.close()


def _start_flow(tmp_path: Path, base: str, port: int,
                run_id: str = "run-flow") -> tuple[HarnessAdapter, EventStore, str]:
    store = EventStore(str(tmp_path / f"{run_id}.db"))
    adapter = HarnessAdapter(store)
    scope = [f"http://127.0.0.1:{port}"]
    adapter.create_run(run_id=run_id, target=base, scope=scope)
    adapter.add_intent({
        "schema_version": "0.1.0",
        "run_id": run_id, "intent_id": "int-1",
        "idempotency_key": f"task-{run_id}",
        "target": base, "scope": scope,
        "objective": "session / batch / lifecycle test",
        "constraints": ["loopback test"],
        "budget": {"minutes": 10, "tool_calls": 80, "tokens": None},
        "evidence_required": ["response"],
        "lease_seconds": 600,
    })
    claimed = adapter.claim(
        run_id=run_id, intent_id="int-1", worker_id="worker-1",
        idempotency_key=f"claim-{run_id}",
    )
    return adapter, store, str(claimed["claim_token"])


# -- 1. persistent session jars ------------------------------------------------

def test_session_jar_persists_across_adapters_and_clear_session(tmp_path, lab):
    (tmp_path / "a").mkdir(exist_ok=True)
    adapter, store, token = _start_flow(tmp_path / "a", lab.base, lab.port)
    run_id = "run-flow"
    login = adapter.observe_http(
        run_id=run_id, intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/login", method="POST",
        session_id="alice", idempotency_key="sess-login-0001",
    )
    assert login["http_status"] == 200

    jar_path = Path(str(tmp_path / "a" / f"{run_id}.db")
                    + f".sessionjars.{run_id}.json")
    assert jar_path.is_file()
    assert stat.S_IMODE(jar_path.stat().st_mode) == 0o600

    # Simulate a new CLI/MCP process: fresh EventStore + HarnessAdapter on the
    # same run database. The in-memory jar is empty; the persisted jar restores it.
    store2 = EventStore(str(tmp_path / "a" / f"{run_id}.db"))
    adapter2 = HarnessAdapter(store2)
    who = adapter2.observe_http(
        run_id=run_id, intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/whoami",
        session_id="alice", idempotency_key="sess-who-0001",
    )
    assert who["http_status"] == 200

    # clear_session empties both the live jar and the persisted snapshot.
    cleared = adapter2.observe_http(
        run_id=run_id, intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/whoami",
        session_id="alice", clear_session=True,
        idempotency_key="sess-who-clear",
    )
    assert cleared["http_status"] == 401
    after_clear = adapter2.observe_http(
        run_id=run_id, intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/whoami",
        session_id="alice", idempotency_key="sess-who-0002",
    )
    assert after_clear["http_status"] == 401
    # A fresh adapter also sees the cleared jar (clear_session is durable).
    adapter3 = HarnessAdapter(EventStore(str(tmp_path / "a" / f"{run_id}.db")))
    still_cleared = adapter3.observe_http(
        run_id=run_id, intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/whoami",
        session_id="alice", idempotency_key="sess-who-0003",
    )
    assert still_cleared["http_status"] == 401

    # Cookie values are not written into EventStore event payloads.
    events_text = json.dumps([ev.payload for ev in store.list_events(limit=10000)])
    assert COOKIE_VALUE not in events_text


def test_persistent_jar_store_ttl_mode_and_corrupt_file(tmp_path):
    base = tmp_path / "x.db"
    jar_store = PersistentJarStore(str(base), ttl_seconds=10)
    jar_store.save("run-a", "alice", [{"name": "sid", "value": "x",
                                       "domain": "127.0.0.1"}], now=100.0)
    loaded = jar_store.load("run-a", "alice", now=105.0)
    assert loaded and loaded[0]["name"] == "sid"
    assert jar_store.load("run-a", "alice", now=200.0) is None
    path = Path(f"{base}.sessionjars.run-a.json")
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    jar_store.clear("run-a", "alice")
    assert jar_store.load("run-a", "alice", now=105.0) is None
    path.write_text("{corrupt", encoding="utf-8")
    assert jar_store.load("run-a", "bob", now=101.0) is None
    with pytest.raises(ValueError):
        jar_store.load("../run", "alice")


# -- default session_id in recipes --------------------------------------------

def test_recipe_default_session_id_applies_to_steps_without_own_session(lab):
    result = run_probe_recipe(
        steps=[
            {"name": "login", "method": "POST", "url": f"{lab.base}/login",
             "assert_status": [200]},
            {"name": "who", "method": "GET", "url": f"{lab.base}/whoami",
             "assert_status": [200]},
        ],
        run_scope=[lab.base],
        default_session_id="alice",
        network_guard=NetworkGuard(allow_private=True),
    )
    assert result["all_assertions_passed"] is True
    assert [s["status"] for s in result["step_results"]] == [200, 200]
    # No default: the jar is not used, so /whoami is unauthorized.
    without = run_probe_recipe(
        steps=[{"name": "who", "method": "GET", "url": f"{lab.base}/whoami",
                "assert_status": [401]}],
        run_scope=[lab.base],
        network_guard=NetworkGuard(allow_private=True),
    )
    assert without["all_assertions_passed"] is True


def test_recipe_default_session_through_adapter_and_mcp(tmp_path, lab):
    (tmp_path / "r").mkdir(exist_ok=True)
    adapter, store, token = _start_flow(tmp_path / "r", lab.base, lab.port)
    scope = [f"http://127.0.0.1:{lab.port}"]
    server = HarnessMCPServer(adapter, coordinator_token="coord-recipe")
    steps = [
        {"name": "login", "method": "POST", "url": f"{lab.base}/login",
         "assert_status": [200]},
        {"name": "who", "method": "GET", "url": f"{lab.base}/whoami",
         "assert_status": [200]},
    ]
    resp = server.handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "run_probe_recipe", "arguments": {
            "run_id": "run-flow", "intent_id": "int-1",
            "worker_id": "worker-1", "claim_token": token,
            "scope": scope, "steps": steps, "session_id": "carol",
        }},
    })
    body = resp["result"]["structuredContent"]
    assert body["ok"] is True, body
    assert body["all_assertions_passed"] is True
    # Schema advertises the default session argument.
    schema = next(t for t in TOOLS if t["name"] == "run_probe_recipe")
    assert "session_id" in schema["inputSchema"]["properties"]
    # The MCP tool is visible for `observe_batch` too.
    assert any(t["name"] == "observe_batch" for t in TOOLS)


# -- observe_batch ------------------------------------------------------------

def test_observe_batch_sequence_evidence_and_default_session(tmp_path, lab):
    (tmp_path / "b").mkdir(exist_ok=True)
    adapter, store, token = _start_flow(tmp_path / "b", lab.base, lab.port)
    result = adapter.observe_batch(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token, session_id="alice",
        items=[
            {"name": "login", "method": "POST", "url": f"{lab.base}/login"},
            {"name": "who", "url": f"{lab.base}/whoami"},
            {"name": "ok", "url": f"{lab.base}/ok"},
        ],
        idempotency_key="batch-basic-1",
    )
    assert result["ok"] is True
    assert result["items_total"] == 3
    assert result["items_executed"] == 3
    assert result["stopped"] is False and result["stop_reason"] is None
    assert [r["http_status"] for r in result["results"]] == [200, 200, 200]
    assert all(r["ok"] is True for r in result["results"])
    assert all(r["session_id"] == "alice" for r in result["results"])
    assert len(result["evidence_refs"]) == 3
    assert all(ref.startswith("sha256:") for ref in result["evidence_refs"])
    status = adapter.status("run-flow")
    ev = [e for e in status["intents"][0]["evidence"]
          if e.get("source") == "http_observation"]
    assert len(ev) == 3


def test_observe_batch_pacing_enforced_between_items(tmp_path, lab):
    (tmp_path / "p").mkdir(exist_ok=True)
    adapter, _store, token = _start_flow(tmp_path / "p", lab.base, lab.port)
    lab.arrivals.clear()
    result = adapter.observe_batch(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token, min_interval_ms=40,
        items=[{"url": f"{lab.base}/ok"}, {"url": f"{lab.base}/ok"}],
        idempotency_key="batch-pacing-1",
    )
    assert result["items_executed"] == 2
    assert len(lab.arrivals) == 2
    assert lab.arrivals[1] - lab.arrivals[0] >= 0.025


def test_observe_batch_stops_on_410_and_reports_lifecycle_hint(tmp_path, lab):
    (tmp_path / "s").mkdir(exist_ok=True)
    adapter, _store, token = _start_flow(tmp_path / "s", lab.base, lab.port)
    result = adapter.observe_batch(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token,
        items=[
            {"name": "ok", "url": f"{lab.base}/ok"},
            {"name": "gone", "url": f"{lab.base}/gone"},
            {"name": "never", "url": f"{lab.base}/ok2"},
        ],
        idempotency_key="batch-stop-1",
    )
    assert result["stopped"] is True
    assert result["stop_reason"] == "stop_status"
    assert result["stop_status"] == 410
    assert result["stop_index"] == 1
    assert result["items_executed"] == 2
    assert lab.hits.get("/ok2", 0) == 0
    assert result["lifecycle_hint"]["kind"] == "target_stopped"
    assert result["results"][1]["lifecycle_hint"]["kind"] == "target_stopped"


def test_observe_batch_custom_stop_statuses_and_disable(tmp_path, lab):
    (tmp_path / "c").mkdir(exist_ok=True)
    adapter, _store, token = _start_flow(tmp_path / "c", lab.base, lab.port)
    # Defaults do not stop on 403, so the batch continues.
    continued = adapter.observe_batch(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token,
        items=[{"url": f"{lab.base}/forbidden"}, {"url": f"{lab.base}/ok"}],
        idempotency_key="batch-403-continue",
    )
    assert continued["items_executed"] == 2 and continued["stopped"] is False
    # Explicit stop list stops on 403 and never probes the third item.
    stopped = adapter.observe_batch(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token, stop_on_statuses=[403],
        items=[{"url": f"{lab.base}/forbidden"},
               {"url": f"{lab.base}/ok3"}],
        idempotency_key="batch-403-stop",
    )
    assert stopped["stopped"] is True
    assert stopped["stop_reason"] == "stop_status"
    assert stopped["stop_status"] == 403
    assert stopped["items_executed"] == 1
    assert lab.hits.get("/ok3", 0) == 0
    # Empty stop list never stops on status.
    no_stop = adapter.observe_batch(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token, stop_on_statuses=[],
        items=[{"url": f"{lab.base}/gone"}, {"url": f"{lab.base}/ok"}],
        idempotency_key="batch-empty-stop-list",
    )
    assert no_stop["stopped"] is False and no_stop["items_executed"] == 2


def test_observe_batch_scope_error_stops_and_is_reported(tmp_path, lab):
    (tmp_path / "e").mkdir(exist_ok=True)
    adapter, _store, token = _start_flow(tmp_path / "e", lab.base, lab.port)
    result = adapter.observe_batch(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token,
        items=[
            {"url": f"{lab.base}/ok"},
            {"url": "http://127.0.0.1:9/out-of-scope"},
            {"url": f"{lab.base}/ok3"},
        ],
        idempotency_key="batch-scope-err",
    )
    assert result["stopped"] is True
    assert result["stop_reason"] == "error"
    assert result["stop_index"] == 1
    assert result["items_executed"] == 2
    assert result["results"][1]["ok"] is False
    assert result["results"][1]["error"] == "scope"
    assert lab.hits.get("/ok3", 0) == 0


def test_observe_batch_validation_errors(tmp_path, lab):
    (tmp_path / "v").mkdir(exist_ok=True)
    adapter, _store, token = _start_flow(tmp_path / "v", lab.base, lab.port)
    base_kwargs = dict(run_id="run-flow", intent_id="int-1",
                       worker_id="worker-1", claim_token=token)

    with pytest.raises(HarnessError, match="non-empty 'items'"):
        adapter.observe_batch(items=[], **base_kwargs)
    with pytest.raises(HarnessError, match="at most 50"):
        adapter.observe_batch(items=[{"url": f"{lab.base}/ok"}] * 51, **base_kwargs)
    with pytest.raises(HarnessError, match="unsupported field"):
        adapter.observe_batch(items=[{"url": f"{lab.base}/ok", "bogus": 1}],
                              **base_kwargs)
    with pytest.raises(HarnessError, match="requires a non-empty 'url'"):
        adapter.observe_batch(items=[{"method": "GET"}], **base_kwargs)
    for bad in (True, -1, float("nan"), "abc", 60001):
        with pytest.raises(HarnessError, match="min_interval_ms"):
            adapter.observe_batch(items=[{"url": f"{lab.base}/ok"}],
                                  min_interval_ms=bad, **base_kwargs)
    for bad_stop in ("410", [True], [99], ["x"]):
        with pytest.raises(HarnessError, match="stop_on_statuses"):
            adapter.observe_batch(items=[{"url": f"{lab.base}/ok"}],
                                  stop_on_statuses=bad_stop, **base_kwargs)


def test_observe_batch_mcp_tool_uses_claim_cache_and_returns_results(tmp_path, lab):
    (tmp_path / "m").mkdir(exist_ok=True)
    store = EventStore(str(tmp_path / "m" / "lasr.db"))
    adapter = HarnessAdapter(store)
    server = HarnessMCPServer(adapter, coordinator_token="coord-batch")
    scope = [f"http://127.0.0.1:{lab.port}"]

    def call(name: str, args: dict[str, Any]) -> dict[str, Any]:
        resp = server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args},
        })
        return resp["result"]["structuredContent"]

    assert call("create_run", {
        "run_id": "run-m", "target": lab.base, "scope": scope,
        "coordinator_token": "coord-batch",
    })["ok"] is True
    assert call("add_intent", {
        "coordinator_token": "coord-batch",
        "packet": {
            "schema_version": "0.1.0", "run_id": "run-m", "intent_id": "int-1",
            "idempotency_key": "task-run-m", "target": lab.base, "scope": scope,
            "objective": "batch via MCP", "constraints": ["loopback"],
            "budget": {"minutes": 10, "tool_calls": 40, "tokens": None},
            "evidence_required": ["response"], "lease_seconds": 300,
        },
    })["ok"] is True
    claim = call("claim", {
        "run_id": "run-m", "intent_id": "int-1", "worker_id": "w-m",
        "idempotency_key": "claim-run-m",
    })
    assert claim["ok"] is True and claim.get("claim_token")
    # claim_token omitted: the MCP server fills it from its claim cache.
    batch = call("observe_batch", {
        "run_id": "run-m", "intent_id": "int-1", "worker_id": "w-m",
        "session_id": "alice", "min_interval_ms": 5,
        "items": [
            {"name": "login", "method": "POST", "url": f"{lab.base}/login"},
            {"name": "who", "url": f"{lab.base}/whoami"},
        ],
    })
    assert batch["ok"] is True, batch
    assert batch["items_executed"] == 2
    assert [r["http_status"] for r in batch["results"]] == [200, 200]
    assert batch["_untrusted"] is True


# -- 3. lifecycle hints --------------------------------------------------------

def test_observe_http_lifecycle_hint_and_status_summary(tmp_path, lab):
    (tmp_path / "l").mkdir(exist_ok=True)
    adapter, _store, token = _start_flow(tmp_path / "l", lab.base, lab.port)
    gone = adapter.observe_http(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/gone",
        idempotency_key="life-gone-1",
    )
    assert gone["http_status"] == 410
    assert gone["lifecycle_hint"]["kind"] == "target_stopped"
    assert gone["lifecycle_hint"]["http_status"] == 410
    ok = adapter.observe_http(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/ok",
        idempotency_key="life-ok-1",
    )
    assert "lifecycle_hint" not in ok
    body_hint = adapter.observe_http(
        run_id="run-flow", intent_id="int-1", worker_id="worker-1",
        claim_token=token, url=f"{lab.base}/stopped200",
        idempotency_key="life-200-1",
    )
    assert body_hint["http_status"] == 200
    assert body_hint["lifecycle_hint"]["kind"] == "target_stopped"
    st = adapter.status("run-flow")
    hints = st["lifecycle_hints"]
    assert len(hints) == 1
    hint = hints[0]
    assert hint["host"] == f"127.0.0.1:{lab.port}"
    assert hint["http_status"] == 410
    assert hint["observations"] == 2
    assert "int-1" in hint["intent_ids"]
    assert hint["evidence_refs"]
    # A run without 410/stopped signals has no lifecycle hints.
    (tmp_path / "n").mkdir(exist_ok=True)
    adapter_ok, _store_ok, token_ok = _start_flow(tmp_path / "n", lab.base,
                                                  lab.port, run_id="run-clean")
    adapter_ok.observe_http(
        run_id="run-clean", intent_id="int-1", worker_id="worker-1",
        claim_token=token_ok, url=f"{lab.base}/ok",
        idempotency_key="clean-ok-1",
    )
    assert adapter_ok.status("run-clean")["lifecycle_hints"] == []


# -- 4. tool surface in docs / instructions ------------------------------------

def test_host_agent_docs_and_instructions_surface_multistep_tools():
    assert "observe_batch" in INSTRUCTIONS
    assert f"{len(TOOLS)} tools" in INSTRUCTIONS
    assert "search_evidence" in INSTRUCTIONS
    docs_root = (Path(__file__).resolve().parents[1]
                 / "src" / "lasr" / "data" / "host_agents")
    for rel in ("antigravity/SKILL.md", "claude_code/lasr-hunter.md",
                "lasr-harness-driver/SKILL.md", "opencode/lasr-hunter.md"):
        text = (docs_root / rel).read_text(encoding="utf-8")
        assert "observe_batch" in text, rel
        assert "run_probe_recipe" in text, rel
        assert "search_evidence" in text, rel
        assert "59" in text, rel
