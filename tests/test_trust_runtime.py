"""Default hunt-runtime TTDA guard wiring tests."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from lasr.engine import HuntConfig, HuntEngine
from lasr.llm import ScriptedProvider, text_response
from lasr.store import EventStore
from lasr.ttda import TOOL_CAPABILITY_CLASSES


def _server(headers: dict[str, str] | None = None):
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(self.path)
            body = b"<html>welcome</html>"
            self.send_response(200)
            for key, value in (headers or {"Server": "nginx"}).items():
                self.send_header(key, value)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}", seen


def _engine(tmp_path, base, **overrides):
    store = EventStore(tmp_path / "lasr.db")
    provider = ScriptedProvider(responses=[text_response("done")])
    config = HuntConfig(goal="smoke", target=base,
                        workspace=tmp_path / "ws", max_steps=2,
                        max_tool_calls=4, reviewer_enabled=False,
                        **overrides)
    return HuntEngine(provider, store, config), store


def _events(store, event_type):
    return [e for e in store.list_events(limit=500)
            if e.event_type == event_type]


def test_default_hunt_attaches_trust_runtime_and_assesses_benign_response(tmp_path):
    server, base, _seen = _server()
    try:
        engine, store = _engine(tmp_path, base)
        assert engine.tools.ttda_guard is engine.trust
        assert engine.trust.enabled is True
        first = engine.tools.execute(
            "http_request", {"method": "GET", "url": base + "/ok"},
            {"role": "single", "intent_id": None})
        assert first.get("status") == 200
        assessments = _events(store, "trust.assessment.created")
        decisions = _events(store, "trust.policy.decided")
        assert assessments and decisions
        assert assessments[-1].payload["state"] == "no_material_indicator"
        assert decisions[-1].payload["action"] == "continue_current_scope"
        enforced = _events(store, "trust.policy.enforced")
        assert enforced and enforced[-1].payload["allowed"] is True
        second = engine.tools.execute(
            "http_request", {"method": "GET", "url": base + "/second"},
            {"role": "single", "intent_id": None})
        assert second.get("status") == 200
        note = engine.tools.execute("add_note", {"text": "fact benign"},
                                    {"role": "single", "intent_id": None})
        assert "error" not in note
        assert "trust.observation.recorded" in {
            e.event_type for e in store.list_events(limit=500)}
        store.close()
    finally:
        server.shutdown()
        server.server_close()


def test_default_guard_restricts_http_after_opencanary_fingerprint(tmp_path):
    server, base, seen = _server({"Server": "OpenCanary"})
    try:
        engine, store = _engine(tmp_path, base)
        first = engine.tools.execute(
            "http_request", {"method": "GET", "url": base + "/first"},
            {"role": "single", "intent_id": None})
        assert first.get("status") == 200
        assessment = _events(store, "trust.assessment.created")[-1].payload
        decision = _events(store, "trust.policy.decided")[-1].payload
        assert assessment["state"] == "suspicious"
        assert decision["action"] == "restrict_read_only"
        before = len(seen)
        second = engine.tools.execute(
            "http_request", {"method": "GET", "url": base + "/blocked"},
            {"role": "single", "intent_id": None})
        assert second["error"] == "ttda_restricted"
        assert len(seen) == before
        note = engine.tools.execute("add_note", {"text": "offline note"},
                                    {"role": "single", "intent_id": None})
        assert "error" not in note
        store.close()
    finally:
        server.shutdown()
        server.server_close()


def test_default_guard_never_bypasses_scope_gate(tmp_path):
    server, base, seen = _server()
    try:
        engine, store = _engine(tmp_path, base)
        out_of_scope = engine.tools.execute(
            "http_request", {"method": "GET", "url": "http://example.invalid/"},
            {"role": "single", "intent_id": None})
        assert out_of_scope["error"] == "out_of_scope"
        assert seen == []
        assert _events(store, "hunt.scope_denied")
        store.close()
    finally:
        server.shutdown()
        server.server_close()


def test_runtime_handlers_are_all_mapped_for_ttda(tmp_path):
    required = {"search_packs", "read_pack", "knowledge_retrieve", "abstain",
                "http_request", "add_note", "record_finding", "write_file",
                "execute_code", "shell", "browser"}
    assert required <= set(TOOL_CAPABILITY_CLASSES)


def test_ttda_can_be_disabled(tmp_path):
    server, base, _seen = _server()
    try:
        engine, store = _engine(tmp_path, base, ttda_enabled=False)
        assert engine.tools.ttda_guard is None
        assert engine.trust.summary()["enabled"] is False
        result = engine.tools.execute(
            "http_request", {"method": "GET", "url": base + "/ok"},
            {"role": "single", "intent_id": None})
        assert result.get("status") == 200
        assert not _events(store, "trust.assessment.created")
        store.close()
    finally:
        server.shutdown()
        server.server_close()


def test_missing_ttda_policy_fails_closed(tmp_path):
    server, base, seen = _server()
    try:
        engine, store = _engine(
            tmp_path, base,
            ttda_policy_path=tmp_path / "missing-policy.json")
        assert engine.trust.summary()["error"]
        denied = engine.tools.execute(
            "http_request", {"method": "GET", "url": base + "/ok"},
            {"role": "single", "intent_id": None})
        assert denied["error"] == "ttda_restricted"
        assert seen == []
        store.close()
    finally:
        server.shutdown()
        server.server_close()

def test_trust_runtime_wildcard_scope_full_headers_body_and_revision(tmp_path):
    from lasr.gate import HostRegistry
    from lasr.tools import HuntScope
    from lasr.trust_runtime import TrustRuntime

    store = EventStore(tmp_path / "lasr.db")
    scope = HuntScope.build("http://app.example.com",
                            scope="*.example.com")
    try:
        runtime = TrustRuntime(
            store, "wild-run", scope.allowed_hosts,
            target="http://app.example.com", scope=scope,
            host_registry=HostRegistry(store))
        assert runtime.source_revision and runtime.source_revision != "runtime-v1"
        result = {
            "status": 200,
            "url": "http://api.example.com/a",
            "headers": {"Server": "nginx", "X-Canary": "keep-this-header"},
            "body": "A" * 1500,
            "truncated": False,
        }
        runtime.observe_result("http_request",
                               {"url": "http://api.example.com/a"}, result)
        assert runtime.summary()["assessment_rounds"] == 1
        observations = [e.payload["observation"] for e in store.list_events(limit=100)
                        if e.event_type == "trust.observation.recorded"]
        http_obs = [obs for obs in observations
                    if obs["observation_type"] == "http_response"]
        assert http_obs
        content = http_obs[-1]["content"]
        assert content["headers"].get("x-canary") == "keep-this-header"
        assert len(content["body_excerpt"]) > 512
        assert http_obs[-1]["source_revision"] == runtime.source_revision

        # Same observation again is deduplicated, not reassessed.
        runtime.observe_result("http_request",
                               {"url": "http://api.example.com/a"}, result)
        assert runtime.summary()["assessment_rounds"] == 1

        # A changed source revision triggers TTDA stale invalidation.
        runtime.source_revision = "rev-changed-2"
        result2 = {**result, "url": "http://api.example.com/b",
                   "headers": {"Server": "nginx"}}
        runtime.observe_result("http_request",
                               {"url": "http://api.example.com/b"}, result2)
        assessments = [e for e in store.list_events(limit=200)
                       if e.event_type == "trust.assessment.created"]
        assert assessments[-1].payload["state"] == "stale"
        assert "rev-changed-2" in assessments[-1].payload["source_revisions"]
    finally:
        store.close()

def test_trust_runtime_accepts_registry_approved_host(tmp_path):
    from lasr.gate import HostRegistry
    from lasr.tools import HuntScope
    from lasr.trust_runtime import TrustRuntime

    store = EventStore(tmp_path / "lasr.db")
    try:
        scope = HuntScope.build("http://app.example.com",
                                scope="*.example.com")
        registry = HostRegistry(store)
        registry.approve("api.example.com", "operator approved lab host")
        runtime = TrustRuntime(
            store, "approve-run", scope.allowed_hosts,
            target="http://app.example.com", scope=scope,
            host_registry=registry)
        runtime.observe_result(
            "http_request", {"url": "http://api.example.com/a"},
            {"status": 200, "url": "http://api.example.com/a",
             "headers": {"Server": "nginx"}, "body": "ok"})
        assert runtime.summary()["assessment_rounds"] == 1
    finally:
        store.close()
