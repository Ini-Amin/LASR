"""Hermetic tests for the bounded http_burst tool."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.policy import PolicyGate
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        self.seen: list[dict] = []
        self._lock = threading.Lock()
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                with lab._lock:
                    lab.seen.append({"path": self.path,
                                     "headers": dict(self.headers)})
                payload = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _tools(tmp_path, target, *, policy=None):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="burstrun01",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(target), policy=policy)
    return tools, store


def test_http_burst_sends_bounded_requests_with_evidence(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        out = tools.execute("http_burst", {
            "method": "GET", "url": lab.base + "/burst", "count": 3},
            {"role": "worker", "intent_id": "i1"})
        assert out["sent"] == 3 and out["requested"] == 3, out
        assert out["statuses"] == [200, 200, 200]
        assert out["unique_statuses"] == [200]
        assert len(lab.seen) == 3
        assert all(req["headers"]["X-Bug-Bounty"] == "Ini-Amin"
                   for req in lab.seen)
        assert all(item["evidence_sha256"] for item in out["results"])
        bursts = [e for e in store.list_events(limit=300)
                  if e.event_type == "http.burst"]
        assert len(bursts) == 1
        assert bursts[0].payload["sent"] == 3
        assert bursts[0].payload["intent_id"] == "i1"
        http_calls = [e for e in store.list_events(limit=300)
                      if e.event_type == "hunt.tool_call"
                      and e.payload.get("tool") == "http_request"]
        assert len(http_calls) == 3
        store.close()
    finally:
        lab.close()


def test_http_burst_clamps_count_and_rejects_invalid(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        out = tools.execute("http_burst", {
            "method": "GET", "url": lab.base + "/burst", "count": 100},
            {"role": "worker"})
        assert out["requested"] == 50 and out["sent"] == 50
        assert len(lab.seen) == 50
        bad = tools.execute("http_burst", {
            "method": "GET", "url": lab.base + "/burst", "count": 0},
            {"role": "worker"})
        assert bad["error"] == "invalid_count"
        store.close()
    finally:
        lab.close()


def test_http_burst_respects_inner_budget(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        calls = {"n": 0}

        def reserve(tool):
            calls["n"] += 1
            if calls["n"] > 2:
                return {"error": "budget_tool_calls", "tool": tool,
                        "message": "global budget reached; wrap up"}
            return None

        out = tools.execute("http_burst", {
            "method": "GET", "url": lab.base + "/burst", "count": 5},
            {"role": "worker", "_reserve_inner_tool": reserve})
        assert out["sent"] == 2 and out["budget_stopped"] is True
        assert calls["n"] == 3
        assert len(lab.seen) == 2
        store.close()
    finally:
        lab.close()


def test_http_burst_obeys_gate_scope_and_policy(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, "http://127.0.0.2:1")
        denied = tools.execute("http_burst", {
            "method": "GET", "url": lab.base + "/burst", "count": 2},
            {"role": "worker"})
        assert denied["error"] == "out_of_scope", denied
        store.close()

        policy = PolicyGate({"http": {"deny_paths": ["/burst"]}})
        tools2, store2 = _tools(tmp_path / "p", lab.base, policy=policy)
        denied2 = tools2.execute("http_burst", {
            "method": "GET", "url": lab.base + "/burst", "count": 2},
            {"role": "worker"})
        assert denied2["error"] == "policy_denied", denied2
        store2.close()
    finally:
        lab.close()


def test_http_burst_is_safe_with_shared_sqlite_store(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        errors: list[BaseException] = []

        def run():
            try:
                out = tools.execute("http_burst", {
                    "method": "GET", "url": lab.base + "/burst", "count": 3},
                    {"role": "worker"})
                assert out["sent"] == 3, out
            except BaseException as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors, errors
        assert len(lab.seen) == 6
        assert len([e for e in store.list_events(limit=500)
                    if e.event_type == "http.burst"]) == 2
        store.close()
    finally:
        lab.close()


def test_http_burst_stops_at_policy_request_cap(tmp_path):
    lab = _Lab()
    try:
        policy = PolicyGate({"http": {"max_requests_total": 2}})
        tools, store = _tools(tmp_path, lab.base, policy=policy)
        out = tools.execute("http_burst", {
            "method": "GET", "url": lab.base + "/burst", "count": 5},
            {"role": "worker"})
        assert out["sent"] == 2, out
        assert out["statuses"] == [200, 200]
        assert out["error"] == "policy_denied"
        assert len(lab.seen) == 2
        assert policy.stats()["total"] == 2
        store.close()
    finally:
        lab.close()


def test_http_burst_exposed_in_codemode(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        code = (
            "out = http_burst(%r, count=2)\n"
            "result = {'sent': out.get('sent'), 'statuses': out.get('statuses')}\n"
            % (lab.base + "/burst")
        )
        out = tools.execute("execute_code", {"code": code}, {"role": "worker"})
        assert out["status"] == "ok", out
        assert out["result"] == {"sent": 2, "statuses": [200, 200]}
        store.close()
    finally:
        lab.close()
