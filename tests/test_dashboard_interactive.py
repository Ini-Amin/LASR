"""Hermetic tests for the interactive dashboard actions.

Covers team launch, model chat, and recorded browser screenshots. No network
provider or target is contacted; provider clients are injected.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from lasr.browser import BrowserTool
from lasr.dashboard import DashboardServer
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore
from lasr.tools import HuntScope


def _get_json(url):
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.status, json.loads(response.read().decode("utf-8"))


def _post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _providers(path, *, reviewer_enabled=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 2,
        "default": "test-profile",
        "connections": {
            "local": {
                "protocol": "openai",
                "base_url": "http://127.0.0.1:9/v1",
                "api_key": "",
                "api_key_env": "",
                "preset": "",
                "last_check": None,
            }
        },
        "profiles": {
            "test-profile": {
                "connection": "local",
                "model": "test-model",
                "planner_model": "test-model",
                "worker_model": "test-model",
                "reviewer_model": "test-model",
                "reasoning_effort": "",
            }
        },
        "routing": {
            "planner": "test-profile",
            "reviewer": "test-profile",
            "reviewer_enabled": reviewer_enabled,
            "workers": ["test-profile"],
            "specialists": {},
            "fallback": "",
        },
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _wait_until(predicate, timeout=5.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("condition not met before timeout")


def test_team_catalog_lists_agents_and_provider_readiness(tmp_path):
    db = tmp_path / "lasr.db"
    EventStore(db).close()
    providers = _providers(tmp_path / "providers.json")
    server = DashboardServer(db, port=0, providers_path=providers).start()
    try:
        status, data = _get_json(server.base_url + "/api/team")
        assert status == 200
        assert data["provider_ready"] is True
        assert data["provider_errors"] == []
        agents = {agent["id"]: agent for agent in data["agents"]}
        assert {"planner", "reviewer", "recon", "generalist"} <= set(agents)
        assert agents["recon"]["selectable"] is True
        assert agents["planner"]["selectable"] is False
        assert [row["name"] for row in data["models"]] == ["test-profile"]
        assert data["daemon"]["running"] is False
    finally:
        server.close()


def test_launch_hunt_runs_in_background_with_selected_team(tmp_path):
    db = tmp_path / "lasr.db"
    EventStore(db).close()
    providers = _providers(tmp_path / "providers.json")
    holders = {}

    def factory(role, spec, timeout):
        if role == "planner":
            provider = ScriptedProvider(responses=[
                tool_call_response("add_intent", {
                    "title": "Review login",
                    "instruction": "Check the login page.",
                    "reason": "Selected recon scope.",
                }, call_id="p1"),
                text_response("queued"),
                tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
            ], model=spec.model)
            holders["planner"] = provider
            return provider
        if role == "worker":
            provider = ScriptedProvider(responses=[
                tool_call_response("add_note", {
                    "text": "login page answered",
                    "kind": "fact",
                }, call_id="w1"),
                text_response("recorded"),
            ], model=spec.model)
            holders["worker"] = provider
            return provider
        return ScriptedProvider(responses=[text_response("ok")], model=spec.model)

    server = DashboardServer(
        db, port=0, providers_path=providers, provider_factory=factory
    ).start()
    try:
        status, launched = _post_json(server.base_url + "/api/hunt", {
            "goal": "Find login issues",
            "target": "http://127.0.0.1:9",
            "agents": ["recon"],
            "workers": 1,
            "max_rounds": 2,
        })
        assert status == 200, launched
        assert launched["started"] is True
        run_id = launched["run_id"]
        assert launched["status"] == "running"
        assert launched["agents"] == ["recon"]

        def finished():
            _, team = _get_json(server.base_url + "/api/team")
            rows = {run["run_id"]: run for run in team["recent"]}
            row = rows.get(run_id)
            return row if row and row["status"] != "running" else None

        row = _wait_until(finished)
        assert row["status"] == "finished"

        _, workspace = _get_json(
            server.base_url + f"/api/workspace?run_id={run_id}")
        assert workspace["goal"] == "Find login issues"
        assert workspace["target"] == "http://127.0.0.1:9"
        assert workspace["finished"] is True
        assert workspace["live"]["status"] == "finished"
        planner_prompt = holders["planner"].calls[0]["messages"][0]["content"]
        assert "- recon:" in planner_prompt
        assert "- auth:" not in planner_prompt
    finally:
        server.close()


def test_launch_hunt_validates_payload_and_provider(tmp_path):
    db = tmp_path / "lasr.db"
    EventStore(db).close()
    server = DashboardServer(db, port=0).start()
    try:
        status, body = _post_json(server.base_url + "/api/hunt", {
            "goal": "",
            "target": "http://127.0.0.1:9",
        })
        assert status == 400 and "goal" in body["error"].lower()

        providers = _providers(tmp_path / "providers.json")
        server_with_providers = DashboardServer(
            db, port=0, providers_path=providers
        ).start()
        try:
            status, body = _post_json(server_with_providers.base_url + "/api/hunt", {
                "goal": "Review",
                "target": "http://127.0.0.1:9",
                "agents": ["not-a-specialist"],
            })
            assert status == 400 and "specialist" in body["error"].lower()
        finally:
            server_with_providers.close()
    finally:
        server.close()


def test_chat_uses_model_with_session_and_agent_context(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    try:
        store.append("hunt.started", {
            "run_id": "chat-run",
            "goal": "Review authentication",
            "target": "http://127.0.0.1:9",
            "mode": "team",
        })
        store.append("hunt.note", {
            "run_id": "chat-run",
            "role": "planner",
            "text": "The login form posts to /session.",
        })
        store.append("hunt.finding", {
            "run_id": "chat-run",
            "id": "f1",
            "title": "Session token not rotated",
            "description": "The cookie stayed valid after login.",
            "severity": "medium",
            "status": "confirmed",
        })
        store.append("hunt.summary", {
            "run_id": "chat-run",
            "status": "finished",
            "final_message": "Review complete.",
        })
    finally:
        store.close()
    providers = _providers(tmp_path / "providers.json")
    holders = {}

    def factory(role, spec, timeout):
        assert role == "chat"
        provider = ScriptedProvider(responses=[
            text_response("Model answer: focus on token rotation.")
        ], model=spec.model)
        holders["chat"] = provider
        return provider

    server = DashboardServer(
        db, port=0, providers_path=providers, provider_factory=factory
    ).start()
    try:
        _, workspace = _get_json(
            server.base_url + "/api/workspace?run_id=chat-run")
        assert workspace["capabilities"]["report_chat"] == "model"

        status, reply = _post_json(server.base_url + "/api/chat", {
            "question": "What should I verify next?",
            "run_id": "chat-run",
            "agent": "reviewer",
            "history": [
                {"role": "user", "content": "Summarize the session."},
                {"role": "assistant", "content": "One finding is recorded."},
            ],
        })
        assert status == 200, reply
        assert reply["mode"] == "model"
        assert reply["answer"] == "Model answer: focus on token rotation."
        assert reply["model"] == "test-model"
        messages = holders["chat"].calls[0]["messages"]
        assert messages[0]["role"] == "system"
        system = messages[0]["content"]
        assert "Review authentication" in system
        assert "Session token not rotated" in system
        assert "reviewer" in system.lower() or "Sage" in system
        assert [m["role"] for m in messages[-3:]] == [
            "user", "assistant", "user"]
        assert messages[-1]["content"] == "What should I verify next?"
    finally:
        server.close()


def test_chat_errors_and_no_provider_fallback(tmp_path):
    db = tmp_path / "lasr.db"
    store = EventStore(db)
    try:
        store.append("hunt.started", {
            "run_id": "chat-run", "goal": "Review", "target": "http://127.0.0.1:9"})
    finally:
        store.close()
    # Point at a missing file so an operator's ~/.config/lasr/providers.json
    # cannot turn this hermetic "no provider configured" test into a real call.
    empty_server = DashboardServer(
        db, port=0, providers_path=tmp_path / "no-providers.json").start()
    try:
        status, body = _post_json(empty_server.base_url + "/api/chat", {
            "question": "Any findings?", "run_id": "chat-run"})
        assert status == 503
        assert body["fallback"] == "local_lookup"
    finally:
        empty_server.close()

    providers = _providers(tmp_path / "providers.json")

    def broken_factory(role, spec, timeout):
        return ScriptedProvider(responses=[], model=spec.model)

    server = DashboardServer(
        db, port=0, providers_path=providers,
        provider_factory=broken_factory
    ).start()
    try:
        status, body = _post_json(server.base_url + "/api/chat", {
            "question": "Any findings?", "run_id": "missing"})
        assert status == 404
        status, body = _post_json(server.base_url + "/api/chat", {
            "question": "Any findings?", "run_id": "chat-run"})
        assert status == 502
        assert body["fallback"] == "local_lookup"
    finally:
        server.close()


def test_browser_projection_and_evidence_endpoint(tmp_path):
    db = tmp_path / "lasr.db"
    png = b"\x89PNG\r\n\x1a\nfake-screenshot"
    store = EventStore(db)
    try:
        digest = store.put_evidence(
            png, "image/png", run_id="browser-run", tool="browser")
        text_digest = store.put_evidence(
            b"not an image", "text/plain", run_id="browser-run", tool="http")
        store.append("hunt.started", {
            "run_id": "browser-run",
            "goal": "Review browser",
            "target": "http://127.0.0.1:9",
        })
        store.append("hunt.browser_action", {
            "run_id": "browser-run",
            "action": "screenshot",
            "role": "worker",
            "intent_id": "i1",
            "worker_id": "worker-1",
            "url": "http://127.0.0.1:9/login",
            "evidence_sha256": digest,
            "path": "screenshots/shot-1.png",
            "byte_length": len(png),
        })
        store.append("hunt.browser_action", {
            "run_id": "browser-run",
            "action": "goto",
            "role": "worker",
            "intent_id": "i1",
            "url": "http://127.0.0.1:9/login",
        })
    finally:
        store.close()
    server = DashboardServer(db, port=0).start()
    try:
        _, workspace = _get_json(
            server.base_url + "/api/workspace?run_id=browser-run")
        assert workspace["capabilities"]["browser"] == "recorded"
        browser = workspace["browser"]
        assert [row["action"] for row in browser["actions"]] == [
            "screenshot", "goto"]
        assert browser["total"] == 2
        assert browser["screenshots"][0]["evidence_sha256"] == digest
        assert browser["screenshots"][0]["url"] == "http://127.0.0.1:9/login"
        assert browser["screenshots"][0]["worker_id"] == "worker-1"

        with urllib.request.urlopen(
            server.base_url + f"/api/evidence/{digest}?run_id=browser-run",
            timeout=5,
        ) as response:
            assert response.status == 200
            assert response.headers.get_content_type() == "image/png"
            assert response.read() == png

        for url, expected in [
            (f"/api/evidence/{digest}?run_id=other-run", 404),
            (f"/api/evidence/{'a' * 64}", 404),
            (f"/api/evidence/{text_digest}", 415),
            ("/api/evidence/not-a-digest", 404),
        ]:
            try:
                urllib.request.urlopen(server.base_url + url, timeout=5)
                raise AssertionError(f"expected HTTP {expected} for {url}")
            except urllib.error.HTTPError as exc:
                assert exc.code == expected, (url, exc.code)
    finally:
        server.close()


def test_browser_screenshot_event_records_evidence_metadata(tmp_path):
    from test_team import FakeBrowserBackend

    store = EventStore(tmp_path / "lasr.db")
    workspace = tmp_path / "ws"
    workspace.mkdir()
    tool = BrowserTool(
        store=store, run_id="shot-run", workspace=workspace,
        scope=HuntScope.build("http://127.0.0.1:9999"),
        identify=("X-Bug-Bounty", "Ini-Amin"),
        backend=FakeBrowserBackend(),
    )
    try:
        result = tool.execute(
            {"action": "screenshot"},
            {"role": "worker", "intent_id": "i1", "worker_id": "worker-1"},
        )
        assert result["evidence_sha256"]
        events = [event for event in store.list_events(limit=200)
                  if event.event_type == "hunt.browser_action"]
        payload = events[-1].payload
        assert payload["action"] == "screenshot"
        assert payload["evidence_sha256"] == result["evidence_sha256"]
        assert payload["path"] == result["path"]
        assert payload["byte_length"] == len(b"\x89PNG-fake-bytes")
        assert store.get_evidence(result["evidence_sha256"]) == (
            b"\x89PNG-fake-bytes")
    finally:
        tool.close()
        store.close()
