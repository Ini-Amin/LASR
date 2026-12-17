"""Hermetic tests for the out-of-band interaction correlator."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.engine import HuntConfig
from lasr.policy import PolicyGate
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor


class _Lab:
    def __init__(self):
        self.feed: list[dict] = []
        self.seen: list[dict] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                lab.seen.append({"path": self.path,
                                 "headers": dict(self.headers)})
                if self.path == "/poll":
                    payload = json.dumps(lab.feed).encode()
                else:
                    payload = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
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


def _tools(tmp_path, target, *, oob_base="", policy=None):
    store = EventStore(tmp_path / "lasr.db")
    tools = ToolExecutor(store=store, run_id="oobrun01",
                         workspace=tmp_path / "ws",
                         scope=HuntScope.build(target),
                         oob_base=oob_base, policy=policy)
    return tools, store


def test_oob_issue_and_poll_correlate_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("LASR_TEST_OOB_TOKEN", "supersecretvalue123")
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base, oob_base=lab.base)
        issued = tools.execute("oob_issue", {"label": "ssrf-probe"},
                               {"role": "worker", "intent_id": "i1"})
        assert issued["token"].startswith("lasr-oobrun01-")
        assert issued["callback_url"] == lab.base + "/" + issued["token"]
        assert issued["label"] == "ssrf-probe"
        token_events = [e for e in store.list_events(limit=200)
                        if e.event_type == "oob.token"]
        assert len(token_events) == 1
        assert token_events[0].payload["token"] == issued["token"]

        lab.feed = [
            {"token": issued["token"], "source": "10.0.0.5",
             "detail": "Authorization: supersecretvalue123"},
            {"token": "unknown-token", "source": "10.0.0.9"},
        ]
        polled = tools.execute("oob_poll", {"url": lab.base + "/poll"},
                               {"role": "worker", "intent_id": "i1"})
        assert polled["status"] == 200, polled
        assert polled["count"] == 1 and polled["new"] == 1, polled
        match = polled["matches"][0]
        assert match["token"] == issued["token"]
        assert match["label"] == "ssrf-probe"
        assert "supersecretvalue123" not in match["snippet"]
        assert "[REDACTED]" in match["snippet"]
        assert lab.seen[-1]["headers"]["X-Bug-Bounty"] == "Ini-Amin"
        blob = store.get_evidence(polled["evidence_sha256"])
        assert blob is not None and b"unknown-token" in blob
        interactions = [e for e in store.list_events(limit=300)
                        if e.event_type == "oob.interaction"]
        assert len(interactions) == 1
        assert interactions[0].payload["token"] == issued["token"]
        assert interactions[0].payload["evidence_sha256"] == \
            polled["evidence_sha256"]
        polls = [e for e in store.list_events(limit=300)
                 if e.event_type == "oob.poll"]
        assert len(polls) == 1 and polls[0].payload["new"] == 1

        again = tools.execute("oob_poll", {"url": lab.base + "/poll"},
                              {"role": "worker", "intent_id": "i1"})
        assert again["count"] == 1 and again["new"] == 0
        assert len([e for e in store.list_events(limit=400)
                    if e.event_type == "oob.interaction"]) == 1
        store.close()
    finally:
        lab.close()


def test_oob_tokens_reload_lazily_from_event_store(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base, oob_base=lab.base)
        issued = tools.execute("oob_issue", {"label": "reload"},
                               {"role": "worker"})
        store.close()
        # A fresh executor for the same run must recover issued tokens from
        # the ledger before correlating a feed.
        store2 = EventStore(tmp_path / "lasr.db")
        tools2 = ToolExecutor(store=store2, run_id="oobrun01",
                              workspace=tmp_path / "ws",
                              scope=HuntScope.build(lab.base),
                              oob_base=lab.base)
        lab.feed = [{"token": issued["token"], "source": "127.0.0.1"}]
        polled = tools2.execute("oob_poll", {"url": lab.base + "/poll"},
                                {"role": "worker"})
        assert polled["count"] == 1 and polled["new"] == 1, polled
        assert polled["matches"][0]["label"] == "reload"
        store2.close()
    finally:
        lab.close()


def test_oob_issue_requires_operator_base(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base)
        result = tools.execute("oob_issue", {}, {"role": "worker"})
        assert result["error"] == "oob_not_configured"
        store.close()
    finally:
        lab.close()


def test_oob_poll_obeys_scope_and_policy(tmp_path):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, "http://127.0.0.2:1")
        denied = tools.execute("oob_poll", {"url": lab.base + "/poll"},
                               {"role": "worker"})
        assert denied["error"] == "out_of_scope", denied
        store.close()

        policy = PolicyGate({"http": {"deny_paths": ["/poll"]}})
        tools2, store2 = _tools(tmp_path / "p", lab.base, policy=policy)
        denied2 = tools2.execute("oob_poll", {"url": lab.base + "/poll"},
                                 {"role": "worker"})
        assert denied2["error"] == "policy_denied", denied2
        store2.close()
    finally:
        lab.close()


def test_oob_exposed_in_codemode_and_config_env(tmp_path, monkeypatch):
    lab = _Lab()
    try:
        tools, store = _tools(tmp_path, lab.base, oob_base=lab.base)
        code = (
            "issued = oob_issue('cm')\n"
            "polled = oob_poll(%r)\n"
            "result = {'token': issued.get('token'), 'count': polled.get('count')}\n"
            % (lab.base + "/poll")
        )
        out = tools.execute("execute_code", {"code": code}, {"role": "worker"})
        assert out["status"] == "ok", out
        assert out["result"]["token"].startswith("lasr-oobrun01-")
        assert out["result"]["count"] == 0
        store.close()

        monkeypatch.setenv("LASR_OOB_BASE", lab.base)
        config = HuntConfig(goal="oob env", target=lab.base)
        assert config.oob_base == lab.base
    finally:
        lab.close()
